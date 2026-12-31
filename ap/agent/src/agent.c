/*
 * wavetail-agent: tiny OpenWrt AP control agent.
 * Current scope: 802.11k client beacon-report sampling policy:
 *   - low-SNR clients sampled every interval_s (default 15 min)
 *   - optional all-clients mode (disabled by default for high density)
 *   - 3-strike blacklist for clients that do not return usable reports
 * Control/desired-state/BTM/EVPN hooks are added separately; this daemon never
 * exposes an inbound network listener.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <pthread.h>
#include <errno.h>
#include <grp.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <signal.h>
#include <sys/stat.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <json-c/json.h>
#include "client_policy.h"
#include "transport_peer.h"
#include <net/if.h>
#include <netinet/ether.h>
#include <netpacket/packet.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <libubus.h>
#include <libubox/blobmsg.h>
#include <libubox/blobmsg_json.h>
#include <libubox/uloop.h>
#include "arp_snoop_pkt.h"
#include "beacon_policy.h"
#include "beacon_obs.h"
#include "locate_req.h"
#include "range_obs.h"
#include "bearing_obs.h"
#include "bearing_capture.h"
#include "sounding.h"
#include "profile_opts.h"
#include "steer.h"
#include "iface_cache.h"
#include "bfd_timer.h"
#include "bfd_pkt.h"
#include "ops_probe.h"
#include "agent_bus.h"
#include "agent_bus.pb.h"
#include <pb_decode.h>
#include <pb_encode.h>

static void copy_str(char *dst, size_t dstsz, const char *src)
{
	if (!dst || !dstsz)
		return;
	if (!src)
		src = "";
	size_t n = 0;
	while (n + 1 < dstsz && src[n])
		n++;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static uint64_t now_ms(void);

static void agent_wait_ms(int ms)
{
	if (ms <= 0)
		return;
	uint64_t deadline = now_ms() + (uint64_t)ms;
	for (;;) {
		uint64_t now = now_ms();
		if (now >= deadline)
			break;
		uint64_t remain = deadline - now;
		uloop_run_timeout(remain > 50 ? 50 : (int)remain);
	}
}

struct agent_async_cmd {
	struct uloop_process proc;
	bool done;
	int status;
};

static void agent_async_cmd_cb(struct uloop_process *p, int ret)
{
	struct agent_async_cmd *c = container_of(p, struct agent_async_cmd, proc);
	c->done = true;
	c->status = WIFEXITED(ret) ? WEXITSTATUS(ret) : -1;
}

/* Wait for a child while continuing to service the uloop. The agent must
 * never stop listening for ubus/agent-bus messages. */
static int wait_child_async(pid_t pid, int timeout_ms)
{
	struct agent_async_cmd c = {
		.proc = { .cb = agent_async_cmd_cb, .pid = pid },
		.done = false,
		.status = -1,
	};
	if (uloop_process_add(&c.proc) < 0) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return -1;
	}
	uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
	while (!c.done) {
		uint64_t now = now_ms();
		if (now >= deadline)
			break;
		uint64_t remain = deadline - now;
		uloop_run_timeout(remain > 50 ? 50 : (int)remain);
	}
	if (!c.done) {
		uloop_process_delete(&c.proc);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return -1;
	}
	return c.status;
}

/* Run a shell command in a child while continuing to service the uloop. */
static int run_command_async(const char *cmd, int timeout_ms)
{
	if (!cmd)
		return -1;
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(127);
	}
	return wait_child_async(pid, timeout_ms);
}

/* Every shell helper in the agent must keep the event loop running. */
#define system(cmd) run_command_async((cmd), 30000)

static int fmt_buf(char *dst, size_t dstsz, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static int fmt_buf(char *dst, size_t dstsz, const char *fmt, ...)
{
	if (!dst || !dstsz)
		return -1;
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(dst, dstsz, fmt, ap);
	va_end(ap);
	return n;
}

static volatile int g_bindings_dirty;
static struct ubus_context *g_ubus;
static void controller_host_from_url(const char *url, char *out, size_t outlen);
static void eapol_activate_iface(const char *iface);
static void eapol_deactivate_if_idle(const char *iface);
static void eapol_idle_cb(struct uloop_timeout *timer);
static uint64_t now_ms(void);
void agent_fp_observe(const char *json);
static void flush_fp_events(void);
static void post_assoc(const char *ifname, const char *mac, bool authorized,
		       bool force, bool new_assoc, bool ft, unsigned akm, uint64_t event_ms);
static void assoc_schedule_post(const char *ifname, const char *mac);
static const char *json_get_string(json_object *obj, const char *key);
static bool json_get_bool_or(json_object *obj, const char *key, bool def);
static bool query_sta_key(const char *iface, const char *mac, char *tk, size_t tklen,
			  char *suite, size_t suitelen, char *aa, size_t aalen);
static void post_keyed_tk(const char *ifname, const char *mac, const char *tk,
			  const char *suite, const char *aa, bool ft);
static bool sta_uses_ft(const char *iface, const char *mac);
static bool sta_key_info(const char *iface, const char *mac, bool *ft, unsigned *akm,
			 char *psk_name, size_t psk_name_len);
static bool sta_authorized_ubus(const char *iface, const char *mac);
static void report_sta_pmk(const char *iface, const char *mac);
static bool pmksa_add_ubus(const char *iface, const char *mac, const char *pmk,
			   const char *pmkid, int akmp, int expires);
static void fetch_pmksa_on_demand(const char *ifname, const char *mac);
static void ondemand_pmksa_forget(const char *iface, const char *mac);
static void queue_beacon_obs(const char *iface, const char *client,
			     const char *bssid, int rcpi, int rsni);
static void post_disconnect(const char *ifname, const char *mac, unsigned reason);
static void relay_wavetail_auth(const char *ifname, const char *mac, const char *frame_hex);
static void policy_on_iface_reconf(void);
static void ensure_policy_ifaces(void);
static void apply_client_action_push(const char *body);
static void apply_blacklist_push(const char *body);
static bool auth_hex_ok(const char *s, size_t min_bytes, size_t max_bytes);
static bool hostapd_auth_tx_ubus(const char *ifname, const char *mac, const char *frame_hex);
static bool hostapd_eapol_tx_ubus(const char *ifname, const char *mac,
				  const unsigned char *frame, size_t len);
static bool hostapd_install_key_ubus(const char *ifname, const char *mac,
				     const char *tk_hex, const char *suite);
static void inject_eap_frame(const unsigned char *frame, size_t len);
static void blacklist_apply_now(const char *mac, bool banned);
static bool client_action_apply(const char *mac, const char *action, long long seq);
static int hex_encode(const unsigned char *in, int n, char *out, int outsz);
static int hex_nibble(char c);
static int hex_to_bytes(const char *hex, unsigned char *out, size_t cap)
{
	if (!hex || !out)
		return -1;
	size_t hlen = strlen(hex);
	if (hlen % 2 || hlen / 2 > cap)
		return -1;
	for (size_t i = 0; i < hlen / 2; i++) {
		int hi = hex_nibble(hex[i * 2]);
		int lo = hex_nibble(hex[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (unsigned char)((hi << 4) | lo);
	}
	return (int)(hlen / 2);
}
#define MAX_SEEN_CLIENTS AP_MAX_STAS
static struct { char iface[32]; char mac[18]; unsigned char l3_reported; } g_seen_clients[MAX_SEEN_CLIENTS];
static int g_seen_clients_n;

static void seen_client_reset_l3(const char *mac)
{
	for (int i = 0; i < g_seen_clients_n; i++)
		if (!strcasecmp(g_seen_clients[i].mac, mac))
			g_seen_clients[i].l3_reported = 0;
}

static void seen_client_forget(const char *iface, const char *mac)
{
	for (int i = 0; i < g_seen_clients_n; i++) {
		if (!strcmp(g_seen_clients[i].iface, iface) &&
		    !strcasecmp(g_seen_clients[i].mac, mac)) {
			g_seen_clients[i] = g_seen_clients[--g_seen_clients_n];
			return;
		}
	}
}

static void seen_client_add(const char *iface, const char *mac)
{
	if (!iface || !*iface || !mac || !*mac)
		return;
	for (int i = 0; i < g_seen_clients_n; i++) {
		if (!strcmp(g_seen_clients[i].iface, iface) &&
		    !strcasecmp(g_seen_clients[i].mac, mac))
			return;
	}
	if (g_seen_clients_n >= MAX_SEEN_CLIENTS)
		return;
	snprintf(g_seen_clients[g_seen_clients_n].iface,
		 sizeof(g_seen_clients[0].iface), "%s", iface);
	snprintf(g_seen_clients[g_seen_clients_n].mac,
		 sizeof(g_seen_clients[0].mac), "%s", mac);
	g_seen_clients[g_seen_clients_n].l3_reported = 0;
	g_seen_clients_n++;
}

static bool snoop_mac_is_associated(const char *mac)
{
	if (!mac || !*mac)
		return false;
	for (int i = 0; i < g_seen_clients_n; i++)
		if (!strcasecmp(g_seen_clients[i].mac, mac))
			return true;
	return false;
}
/* wavetail controller-handshake BSSes: MAC -> BSS netdev, rebuilt on each
 * desired-state apply, used by the authorize path below. */
struct handshake_bss_entry { char mac[18]; char ifname[32]; bool splitmac; };
static struct handshake_bss_entry g_keyed_map[64];
static int g_keyed_n;
static bool g_bss_map_ready;

static bool ifname_is_keyed(const char *ifname)
{
	if (!ifname)
		return false;
	for (int j = 0; j < g_keyed_n; j++)
		if (!strcmp(g_keyed_map[j].ifname, ifname))
			return true;
	return false;
}

static bool ifname_is_splitmac(const char *ifname)
{
	if (!ifname)
		return false;
	for (int j = 0; j < g_keyed_n; j++)
		if (g_keyed_map[j].splitmac && !strcmp(g_keyed_map[j].ifname, ifname))
			return true;
	return false;
}

/* 802.11r FT-enabled BSS ifnames. */
static char g_ft_ifnames[64][32];
static int g_ft_n;

/* SAE/OWE-enabled BSS ifnames (hostapd owns SAE auth / OWE DH; its PMK is
 * reported to the controller for SAE/FT-SAE/OWE key tracking and keyed BSSes). */
static char g_sae_ifnames[64][32];
static int g_sae_n;

static bool ifname_is_sae(const char *ifname)
{
	if (!ifname)
		return false;
	for (int j = 0; j < g_sae_n; j++)
		if (!strcmp(g_sae_ifnames[j], ifname))
			return true;
	return false;
}

/* BSS ifnames that use hostapd PMKSA caching (non-keyed OKC/FT or keyed FT).
 * These get on-demand PMKSA fetches from the controller when a client
 * probes/authenticates/associates before desired-state preprovisioning. */
static char g_pmksa_ifnames[64][32];
static int g_pmksa_n;
struct ondemand_pmksa { char iface[32]; char mac[18]; char pmkid[33]; };
static struct ondemand_pmksa g_ondemand_pmksa[AP_MAX_STAS];
static int g_ondemand_pmksa_n;
struct ondemand_pending { char iface[32]; char mac[18]; uint64_t token; };
static struct ondemand_pending g_ondemand_pending[AP_MAX_STAS];
static int g_ondemand_pending_n;
static uint64_t g_ondemand_token;

static bool ifname_is_pmksa(const char *ifname)
{
	if (!ifname)
		return false;
	for (int j = 0; j < g_pmksa_n; j++)
		if (!strcmp(g_pmksa_ifnames[j], ifname))
			return true;
	return false;
}

static bool safe_ft_token(const char *s)
{
	size_t n;
	if (!s || !(n = strlen(s)) || n > 48)
		return false;
	for (const char *p = s; *p; p++) {
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' ||
		      *p == '.'))
			return false;
	}
	return true;
}


#define MAX_PENDING_ASSOC AP_MAX_STAS
struct pending_assoc {
	char ifname[IFNAMSIZ];
	char mac[18];
	uint64_t at_ms;
};
/* Hostapd retries an (Re)Association Response when the first response takes
 * longer than the client's assoc retry timer (~100ms on ath12k). Each request
 * produces an "assoc" ubus notification; collapse the retry into the same
 * association so the controller doesn't invalidate a just-finished handshake. */
#define ASSOC_RETRY_DEDUP_MS 2000ULL
#define MAX_LAST_ASSOC AP_MAX_STAS
static struct { char ifname[IFNAMSIZ]; char mac[18]; uint64_t at_ms; } g_last_assoc[MAX_LAST_ASSOC];
static int g_last_assoc_n;
static struct pending_assoc g_pending_assoc[MAX_PENDING_ASSOC];
static int g_pending_assoc_n;
static char g_boot_id[64];

static void init_boot_id(void)
{
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");
	if (!f)
		return;
	char buf[64] = {0};
	if (fgets(buf, sizeof(buf), f)) {
		size_t n = 0;
		for (const char *p = buf; *p && n + 1 < sizeof(g_boot_id); p++) {
			if ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
			    (*p >= 'A' && *p <= 'F') || *p == '-')
				g_boot_id[n++] = *p;
		}
		g_boot_id[n] = 0;
	}
	fclose(f);
}

static uint64_t take_pending_assoc(const char *ifname, const char *mac)
{
	for (int i = 0; i < g_pending_assoc_n; i++) {
		if (!strcmp(g_pending_assoc[i].ifname, ifname) &&
		    !strcasecmp(g_pending_assoc[i].mac, mac)) {
			uint64_t at_ms = g_pending_assoc[i].at_ms;
			g_pending_assoc[i] = g_pending_assoc[--g_pending_assoc_n];
			return at_ms;
		}
	}
	return 0;
}

static bool assoc_retry_is_duplicate(const char *ifname, const char *mac,
				     uint64_t at_ms)
{
	for (int i = 0; i < g_last_assoc_n; i++) {
		if (!strcmp(g_last_assoc[i].ifname, ifname) &&
		    !strcasecmp(g_last_assoc[i].mac, mac)) {
			bool dup = at_ms > g_last_assoc[i].at_ms &&
				   at_ms - g_last_assoc[i].at_ms < ASSOC_RETRY_DEDUP_MS;
			g_last_assoc[i].at_ms = at_ms;
			return dup;
		}
	}
	int slot = -1;
	if (g_last_assoc_n < MAX_LAST_ASSOC) {
		slot = g_last_assoc_n++;
	} else {
		/* Evict the oldest entry: disconnect events may be missed or
		 * the table may hold more MACs than were seen recently. */
		slot = 0;
		for (int i = 1; i < g_last_assoc_n; i++) {
			if (g_last_assoc[i].at_ms < g_last_assoc[slot].at_ms)
				slot = i;
		}
	}
	copy_str(g_last_assoc[slot].ifname, sizeof(g_last_assoc[slot].ifname), ifname);
	copy_str(g_last_assoc[slot].mac, sizeof(g_last_assoc[slot].mac), mac);
	g_last_assoc[slot].at_ms = at_ms;
	return false;
}

static void assoc_retry_forget(const char *ifname, const char *mac)
{
	for (int i = 0; i < g_last_assoc_n; i++) {
		if (!strcmp(g_last_assoc[i].ifname, ifname) &&
		    !strcasecmp(g_last_assoc[i].mac, mac)) {
			g_last_assoc[i] = g_last_assoc[--g_last_assoc_n];
			return;
		}
	}
}

static void assoc_post_cb(struct uloop_timeout *timer)
{
	(void)timer;
	int n = g_pending_assoc_n;
	for (int i = 0; i < n && g_pending_assoc_n > 0; i++) {
		/* Pop before posting: callbacks may schedule a new association
		 * reentrantly. New entries stay queued for the next timer. */
		struct pending_assoc item = g_pending_assoc[0];
		g_pending_assoc_n--;
		if (g_pending_assoc_n > 0)
			memmove(&g_pending_assoc[0], &g_pending_assoc[1],
				(size_t)g_pending_assoc_n * sizeof(g_pending_assoc[0]));
		const char *ifname = item.ifname;
		const char *mac = item.mac;
		uint64_t at_ms = item.at_ms;
		bool tk_reported = false;
		bool authorized = false;
		bool ft = false;
		unsigned akm = 0;
		(void)sta_key_info(ifname, mac, &ft, &akm, NULL, 0);
		if (ifname_is_keyed(ifname)) {
			char tk[33], suite[8], aa[18];
			if (query_sta_key(ifname, mac, tk, sizeof(tk), suite,
					  sizeof(suite), aa, sizeof(aa))) {
				post_keyed_tk(ifname, mac, tk, suite, aa, ft);
				tk_reported = true;
			}
			/* A queued new_assoc report can be processed after the
			 * controller-handshake already authorized the
			 * station (slow controller / many pending events).
			 * Report the real port-authorized state so the
			 * controller keeps the live PTK instead of invalidating
			 * it and re-sending an M1 the connected client ignores. */
			authorized = tk_reported || sta_authorized_ubus(ifname, mac);
		}
		bool duplicate = assoc_retry_is_duplicate(ifname, mac, at_ms);
		post_assoc(ifname, mac, authorized, true, !duplicate, ft, akm, at_ms);
		if (ifname_is_sae(ifname))
			report_sta_pmk(ifname, mac);
	}
	/* A steady stream of joins must not starve deferred observations. */
	flush_fp_events();
}

static void assoc_schedule_post(const char *ifname, const char *mac)
{
	unsigned int m[6];
	char extra[2];
	char cmac[18];
	if (!ifname || !mac || !*ifname || !*mac)
		return;
	if (sounding_is_sta_mac(mac))
		return;
	/* Validate/canonicalize the ubus-supplied MAC before buffering it. */
	if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
		   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6)
		return;
	if (m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
	    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
		return;
	snprintf(cmac, sizeof(cmac), "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
	seen_client_add(ifname, cmac);
	seen_client_reset_l3(cmac);
	/* Drop duplicate pending entries for the same (ifname, client). */
	for (int i = 0; i < g_pending_assoc_n; i++) {
		if (!strcmp(g_pending_assoc[i].ifname, ifname) &&
		    !strcasecmp(g_pending_assoc[i].mac, cmac))
			return;
	}
	if (g_pending_assoc_n >= MAX_PENDING_ASSOC)
		return;
	snprintf(g_pending_assoc[g_pending_assoc_n].ifname,
		 sizeof(g_pending_assoc[g_pending_assoc_n].ifname), "%s", ifname);
	snprintf(g_pending_assoc[g_pending_assoc_n].mac,
		 sizeof(g_pending_assoc[g_pending_assoc_n].mac), "%s", cmac);
	g_pending_assoc[g_pending_assoc_n].at_ms = now_ms();
	g_pending_assoc_n++;
	/* Event-driven: report immediately, never wait for a timer. */
	assoc_post_cb(NULL);
}

/// Execute `{"authorize":[{"mac":"…"}]}` actions from a controller response:
/// set the mac80211 authorized flag for controller-handshake STAs via the
/// patched hostapd's ubus method (same call wpa_auth makes post-handshake).
static void authorize_client(const char *mac, const char *method)
{
	if (!method || !*method)
		method = "unknown";
	unsigned int m[6];
	char extra[2];
	if (!mac || !*mac)
		return;
	if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
		   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6)
		return;
	if (m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
	    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
		return;
	char cmac[18];
	snprintf(cmac, sizeof(cmac), "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
	for (int j = 0; j < g_keyed_n; j++) {
		if (!g_ubus || !safe_ft_token(g_keyed_map[j].ifname))
			continue;
		char obj[64];
		snprintf(obj, sizeof(obj), "hostapd.%s", g_keyed_map[j].ifname);
		uint32_t id = 0;
		if (ubus_lookup_id(g_ubus, obj, &id) != 0)
			continue;
		struct blob_buf b = {0};
		blob_buf_init(&b, 0);
		blobmsg_add_string(&b, "addr", cmac);
		int ret = ubus_invoke(g_ubus, id, "wavetail_authorize",
				      b.head, NULL, NULL, 50);
		blob_buf_free(&b);
		if (ret == 0) {
			fprintf(stderr, "authorize %s on %s method=%s\n",
				cmac, g_keyed_map[j].ifname, method);
			break;
		}
	}
}

/* Execute `{"authorize":[{"mac":"…"}]}` actions from a controller response:
 * set the mac80211 authorized flag for controller-handshake STAs via the
 * patched hostapd's ubus method (same call wpa_auth makes post-handshake). */
static void run_authorize(const char *resp)
{
	json_object *root, *arr;
	if (!resp || !*resp)
		return;
	root = json_tokener_parse(resp);
	if (!root)
		return;
	if (json_object_object_get_ex(root, "authorize", &arr) &&
	    json_object_get_type(arr) == json_type_array) {
		size_t n = json_object_array_length(arr);
		for (size_t i = 0; i < n; i++) {
			json_object *e = json_object_array_get_idx(arr, i);
			const char *mac = json_get_string(e, "mac");
			const char *method = json_get_string(e, "method");
			authorize_client(mac, method);
		}
	}
	json_object_put(root);
}

static void assoc_bus_cb_pb(void *ctx, bool ok, const char *status,
			    const char *body, size_t body_len)
{
	(void)ctx; (void)status;
	if (!ok || !body || !body_len)
		return;
	wavetail_EapolResponse msg = wavetail_EapolResponse_init_zero;
	pb_istream_t stream = pb_istream_from_buffer((const pb_byte_t *)body, body_len);
	if (!pb_decode(&stream, wavetail_EapolResponse_fields, &msg))
		return;
	for (pb_size_t i = 0; i < msg.frames_count; i++)
		inject_eap_frame(msg.frames[i].bytes, msg.frames[i].size);
	for (pb_size_t i = 0; i < msg.authorize_count; i++)
		authorize_client(msg.authorize[i].mac, msg.authorize[i].method);
}

static void eap_bus_cb_pb(void *ctx, bool ok, const char *status,
			  const char *body, size_t body_len)
{
	(void)ctx; (void)status;
	if (!ok || !body || !body_len)
		return;
	wavetail_EapResponse msg = wavetail_EapResponse_init_zero;
	pb_istream_t stream = pb_istream_from_buffer((const pb_byte_t *)body, body_len);
	if (!pb_decode(&stream, wavetail_EapResponse_fields, &msg))
		return;
	for (pb_size_t i = 0; i < msg.frames_count; i++)
		inject_eap_frame(msg.frames[i].bytes, msg.frames[i].size);
}

static void client_bus_cb_pb(void *ctx, bool ok, const char *status,
			     const char *body, size_t body_len)
{
	(void)ctx; (void)status;
	if (!ok || !body || !body_len)
		return;
	wavetail_ClientResponse msg = wavetail_ClientResponse_init_zero;
	pb_istream_t stream = pb_istream_from_buffer((const pb_byte_t *)body, body_len);
	if (!pb_decode(&stream, wavetail_ClientResponse_fields, &msg))
		return;
	for (pb_size_t i = 0; i < msg.frames_count; i++)
		inject_eap_frame(msg.frames[i].bytes, msg.frames[i].size);
}

static bool agent_push_cb(const char *path, uint32_t body_format,
			  const char *body, size_t body_len)
{
	if (!path || !body)
		return false;
	if (body_format == 1) {
		pb_istream_t stream = pb_istream_from_buffer((const pb_byte_t *)body, body_len);
		if (!strcmp(path, "/v1/agent/authorize")) {
			wavetail_AuthorizePush msg = wavetail_AuthorizePush_init_zero;
			if (!pb_decode(&stream, wavetail_AuthorizePush_fields, &msg))
				return false;
			for (pb_size_t i = 0; i < msg.authorize_count; i++)
				authorize_client(msg.authorize[i].mac, msg.authorize[i].method);
			return true;
		}
		if (!strcmp(path, "/v1/agent/client_action")) {
			wavetail_ClientActionPush msg = wavetail_ClientActionPush_init_zero;
			if (!pb_decode(&stream, wavetail_ClientActionPush_fields, &msg))
				return false;
			(void)client_action_apply(msg.mac, msg.action, (long long)msg.seq);
			return true;
		}
		if (!strcmp(path, "/v1/agent/blacklist")) {
			wavetail_BlacklistPush msg = wavetail_BlacklistPush_init_zero;
			if (!pb_decode(&stream, wavetail_BlacklistPush_fields, &msg))
				return false;
			blacklist_apply_now(msg.mac, msg.banned);
			return true;
		}
		if (!strcmp(path, "/v1/agent/auth_tx")) {
			/* Controller-initiated SAE t0 retransmission (802.11-2020
			 * 12.4.8.4): same wire shape as AuthReport. */
			wavetail_AuthReport msg = wavetail_AuthReport_init_zero;
			if (!pb_decode(&stream, wavetail_AuthReport_fields, &msg))
				return false;
			char out[1024];
			if (msg.frame.size == 0 ||
			    msg.frame.size >= sizeof(out) / 2 ||
			    hex_encode(msg.frame.bytes, (int)msg.frame.size,
				       out, sizeof(out)) < 0 ||
			    !auth_hex_ok(out, 30, 512))
				return false;
			return hostapd_auth_tx_ubus(msg.iface, msg.mac, out);
		}
		if (!strcmp(path, "/v1/agent/eapol_tx")) {
			/* Controller-initiated EAP/EAPOL frame for a non-split-MAC
			 * controller-handshake BSS (4-way M1/M3 or EAP retransmit). */
			wavetail_AuthReport msg = wavetail_AuthReport_init_zero;
			if (!pb_decode(&stream, wavetail_AuthReport_fields, &msg))
				return false;
			if (msg.frame.size == 0)
				return false;
			return hostapd_eapol_tx_ubus(msg.iface, msg.mac,
						     msg.frame.bytes, msg.frame.size);
		}
		if (!strcmp(path, "/v1/agent/install_key")) {
			wavetail_InstallKeyPush msg = wavetail_InstallKeyPush_init_zero;
			if (!pb_decode(&stream, wavetail_InstallKeyPush_fields, &msg))
				return false;
			char tk[33];
			if (msg.tk.size != 16 ||
			    hex_encode(msg.tk.bytes, (int)msg.tk.size, tk, sizeof(tk)) < 0)
				return false;
			return hostapd_install_key_ubus(msg.iface, msg.mac, tk, msg.suite);
		}
		return false;
	}
	if (!strcmp(path, "/v1/agent/authorize")) {
		run_authorize(body);
		return true;
	}
	if (!strcmp(path, "/v1/agent/client_action")) {
		apply_client_action_push(body);
		return true;
	}
	if (!strcmp(path, "/v1/agent/blacklist")) {
		apply_blacklist_push(body);
		return true;
	}
	return false;
}

/* Apply controller-provided OKC/FT PMKSA entries to hostapd via the standard
 * PMKSA_ADD control-interface command, and remove entries that disappeared
 * from the desired state (PMKSA_DEL via the patched ubus method). Runs on
 * every desired poll; unchanged entries are not re-applied. */
struct applied_pmksa {
	char iface[32];
	char mac[18];
	char pmk[65];
	char pmkid[33];
};
static struct applied_pmksa g_pmksa_applied[AP_MAX_STAS];
static int g_pmksa_applied_n;

static bool pmksa_same(const struct applied_pmksa *a, const char *iface,
		       const char *mac, const char *pmk, const char *pmkid)
{
	return !strcmp(a->iface, iface) && !strcasecmp(a->mac, mac) &&
	       !strcmp(a->pmk, pmk) && !strcmp(a->pmkid, pmkid);
}

static void pmksa_del(const char *iface, const char *mac)
{
	if (!iface || !safe_ft_token(iface) || !mac)
		return;
	char cmd[256];
	fmt_buf(cmd, sizeof(cmd),
		 "ubus call hostapd.%s wavetail_pmksa_del '{\"addr\":\"%s\"}' 2>/dev/null",
		 iface, mac);
	(void)system(cmd);
}

static void run_pmksa(const char *resp)
{
	json_object *root, *arr;
	if (!resp || !*resp)
		return;
	root = json_tokener_parse(resp);
	if (!root)
		return;
	if (!json_object_object_get_ex(root, "pmksa", &arr) ||
	    json_object_get_type(arr) != json_type_array) {
		json_object_put(root);
		return;
	}
	bool keep[AP_MAX_STAS] = {0};
	size_t n = json_object_array_length(arr);
	for (size_t i = 0; i < n && i < AP_MAX_STAS; i++) {
		json_object *e = json_object_array_get_idx(arr, i);
		const char *iface = json_get_string(e, "iface");
		const char *mac = json_get_string(e, "mac");
		const char *pmk = json_get_string(e, "pmk");
		const char *pmkid = json_get_string(e, "pmkid");
		unsigned int m[6];
		char extra[2], cmac[18];
		if (!iface || !safe_ft_token(iface) || !mac ||
		    sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
			   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6 ||
		    m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
		    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
			continue;
		if (!pmk || strlen(pmk) != 64 || !pmkid || strlen(pmkid) != 32)
			continue;
		bool hex_ok = true;
		for (const char *p = pmk; *p; p++)
			if (!isxdigit((unsigned char)*p)) hex_ok = false;
		for (const char *p = pmkid; *p; p++)
			if (!isxdigit((unsigned char)*p)) hex_ok = false;
		if (!hex_ok)
			continue;
		json_object *o = NULL;
		int akmp = 1, expires = 43200;
		if (json_object_object_get_ex(e, "akmp", &o) && o)
			akmp = json_object_get_int(o);
		if (json_object_object_get_ex(e, "expires_s", &o) && o)
			expires = json_object_get_int(o);
		if (expires <= 0 || expires > 86400)
			expires = 43200;
		if (akmp <= 0)
			akmp = 1;
		snprintf(cmac, sizeof(cmac), "%02x:%02x:%02x:%02x:%02x:%02x",
			 m[0], m[1], m[2], m[3], m[4], m[5]);
		int found = -1;
		for (int j = 0; j < g_pmksa_applied_n; j++) {
			if (pmksa_same(&g_pmksa_applied[j], iface, cmac, pmk, pmkid)) {
				found = j;
				break;
			}
		}
		if (found >= 0) {
			keep[found] = true;
			continue;
		}
		bool added = pmksa_add_ubus(iface, cmac, pmk, pmkid, akmp, expires);
		if (!added) {
			char cmd[512];
			fmt_buf(cmd, sizeof(cmd),
				 "/usr/sbin/hostapd_cli -i %s PMKSA_ADD %s %s %s %d %d 2>/dev/null",
				 iface, cmac, pmkid, pmk, expires, akmp);
			added = system(cmd) == 0;
		}
		if (!added) {
			fprintf(stderr, "pmksa add %s on %s failed\n", cmac, iface);
			continue;
		}
		/* Replace an older entry for the same (iface, mac) in our cache. */
		int slot = -1;
		for (int j = 0; j < g_pmksa_applied_n; j++) {
			if (!strcmp(g_pmksa_applied[j].iface, iface) &&
			    !strcasecmp(g_pmksa_applied[j].mac, cmac)) {
				slot = j;
				break;
			}
		}
		if (slot < 0 && g_pmksa_applied_n < AP_MAX_STAS)
			slot = g_pmksa_applied_n++;
		if (slot >= 0) {
			snprintf(g_pmksa_applied[slot].iface,
				 sizeof(g_pmksa_applied[slot].iface), "%s", iface);
			snprintf(g_pmksa_applied[slot].mac,
				 sizeof(g_pmksa_applied[slot].mac), "%s", cmac);
			snprintf(g_pmksa_applied[slot].pmk,
				 sizeof(g_pmksa_applied[slot].pmk), "%s", pmk);
			snprintf(g_pmksa_applied[slot].pmkid,
				 sizeof(g_pmksa_applied[slot].pmkid), "%s", pmkid);
			keep[slot] = true;
		}
	}
	/* Remove stale entries that are no longer in the desired set. */
	int w = 0;
	for (int j = 0; j < g_pmksa_applied_n; j++) {
		if (!keep[j]) {
			pmksa_del(g_pmksa_applied[j].iface, g_pmksa_applied[j].mac);
			continue;
		}
		if (w != j)
			g_pmksa_applied[w] = g_pmksa_applied[j];
		w++;
	}
	g_pmksa_applied_n = w;
	json_object_put(root);
}

static void iface_for_bssid(const unsigned char *bssid, char *out, size_t outlen);
static void post_bfd_state(const char *ip, bool up);
static void report_ap_info(void);

/* Per-AP client tracking (beacon policy): sized for AP_MAX_STAS associated
 * clients (>= 2048), well above the 256/radio minimum and triple-radio
 * 768-client floor. */
#define MAX_CLIENTS AP_MAX_STAS
#define MAX_IFACES 32

struct config {
	char *controllers[2];
	int controller_count;
	char *hostname;
	char *cert;
	char *key;
	char *ca;
	int poll_interval_s;
	char *binding_iface;
	char *binding_exclude_ips;
	bool report_bindings;
	bool apply_profile;
	bool bfd_enabled;
	bool beacon_policy_enabled;
	bool all_clients;
	int low_snr_threshold_dbm;
	int interval_s;
	int report_timeout_s;
	int strikes;
	int blacklist_s;
	int bus_port;
};

struct client_state {
	char mac[32];
	char iface[64];
	time_t next_request;
	time_t pending_until;
	time_t blacklist_until;
	time_t last_seen;
	time_t locate_after;
	int strikes;
	bool pending;
	bool weak;
};

static struct config g_cfg;

static const char *agent_ap_name(void)
{
	if (g_cfg.hostname && *g_cfg.hostname)
		return g_cfg.hostname;
	static char host[64];
	if (!host[0]) {
		FILE *f = fopen("/proc/sys/kernel/hostname", "r");
		if (f) {
			if (fgets(host, sizeof(host), f)) {
				char *nl = strchr(host, '\n');
				if (nl) *nl = 0;
			}
			fclose(f);
		}
	}
	return host[0] ? host : "unknown";
}
static char g_active_tunnel_mode[32] = "local-breakout";
static char g_protection_store[16] = "none";
static const char *g_protection = g_protection_store;
static char g_transport_ip[2][INET6_ADDRSTRLEN];
static bool g_transport_configured;
static bool g_tunnel_ready;

static const char *canonical_tunnel_mode(const char *mode)
{
	if (!mode) return "";
	if (!strcmp(mode, "local_breakout")) return "local-breakout";
	if (!strcmp(mode, "gre")) return "gre-raw-crypted";
	if (!strcmp(mode, "gre-plain")) return "gre-decrypted";
	return mode;
}
static struct ubus_subscriber g_sub;
static struct ubus_event_handler g_obj_ev;
static struct iface_entry g_ifaces[MAX_IFACES];
static int g_iface_count;
static struct client_state g_clients[MAX_CLIENTS];
static int g_client_count;

struct sta_auth_ctx {
	const char *mac;
	bool authorized;
};

static void sta_auth_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	(void)type;
	struct sta_auth_ctx *ctx = req->priv;
	if (!ctx || !msg)
		return;
	enum { CL_CLIENTS, __CL_MAX };
	static const struct blobmsg_policy top[__CL_MAX] = {
		[CL_CLIENTS] = { .name = "clients", .type = BLOBMSG_TYPE_TABLE },
	};
	struct blob_attr *tb[__CL_MAX] = {0};
	blobmsg_parse(top, __CL_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
	if (!tb[CL_CLIENTS])
		return;
	struct blob_attr *cattr;
	int rem;
	blobmsg_for_each_attr(cattr, tb[CL_CLIENTS], rem) {
		if (blobmsg_type(cattr) != BLOBMSG_TYPE_TABLE)
			continue;
		const char *mac = blobmsg_name(cattr);
		if (!mac || strcasecmp(mac, ctx->mac))
			continue;
		enum { C_AUTHORIZED, __C_MAX };
		static const struct blobmsg_policy cp[__C_MAX] = {
			[C_AUTHORIZED] = { .name = "authorized", .type = BLOBMSG_TYPE_BOOL },
		};
		struct blob_attr *c[__C_MAX] = {0};
		blobmsg_parse(cp, __C_MAX, c, blobmsg_data(cattr), blobmsg_len(cattr));
		if (c[C_AUTHORIZED])
			ctx->authorized = blobmsg_get_bool(c[C_AUTHORIZED]);
		return;
	}
}

static bool sta_authorized_ubus(const char *iface, const char *mac)
{
	if (!g_ubus || !iface || !safe_ft_token(iface) || !mac || !*mac)
		return false;
	char obj[64];
	snprintf(obj, sizeof(obj), "hostapd.%s", iface);
	uint32_t id = 0;
	if (ubus_lookup_id(g_ubus, obj, &id) != 0)
		return false;
	struct sta_auth_ctx ctx = { .mac = mac, .authorized = false };
	ubus_invoke(g_ubus, id, "get_clients", NULL, sta_auth_cb, &ctx, 50);
	return ctx.authorized;
}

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
	copy_str(out, outlen, v);
}

static bool parse_bool(const char *s)
{
	return !strcmp(s, "true") || !strcmp(s, "1") || !strcmp(s, "yes") || !strcmp(s, "on");
}

static int load_config(const char *path, struct config *cfg)
{
	cfg->poll_interval_s = 30;
	cfg->binding_iface = strdup("br100");
	cfg->binding_exclude_ips = strdup("");
	cfg->report_bindings = true;
	cfg->apply_profile = true;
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
		char buf[512];
		if (!strcmp(k, "controllers")) {
			char *p = v;
			while (*p && cfg->controller_count < 2) {
				while (*p && (*p == '[' || *p == ' ' || *p == '\t' || *p == ',')) p++;
				if (*p == ']' || !*p) break;
				if (*p == '"') {
					char *start = ++p;
					while (*p && *p != '"') p++;
					if (*p) *p++ = 0;
					cfg->controllers[cfg->controller_count++] = strdup(start);
				} else {
					char *start = p;
					while (*p && *p != ',' && *p != ']') p++;
					if (*p) *p++ = 0;
					cfg->controllers[cfg->controller_count++] = strdup(trim(start));
				}
			}
			continue;
		}
		unquote(v, buf, sizeof(buf));
		if (!strcmp(k, "cert")) cfg->cert = strdup(buf);
		else if (!strcmp(k, "key")) cfg->key = strdup(buf);
		else if (!strcmp(k, "ca")) cfg->ca = strdup(buf);
		else if (!strcmp(k, "poll_interval_s")) cfg->poll_interval_s = atoi(buf);
		else if (!strcmp(k, "binding_iface")) cfg->binding_iface = strdup(buf);
		else if (!strcmp(k, "hostname")) cfg->hostname = strdup(buf);
		else if (!strcmp(k, "binding_exclude_ips")) cfg->binding_exclude_ips = strdup(buf);
		else if (!strcmp(k, "report_bindings")) cfg->report_bindings = parse_bool(buf);
		else if (!strcmp(k, "apply_profile")) cfg->apply_profile = parse_bool(buf);
		else if (!strcmp(k, "bfd_enabled")) cfg->bfd_enabled = parse_bool(buf);
		else if (!strcmp(k, "beacon_policy_enabled")) cfg->beacon_policy_enabled = parse_bool(buf);
		else if (!strcmp(k, "all_clients")) cfg->all_clients = parse_bool(buf);
		else if (!strcmp(k, "low_snr_threshold_dbm")) cfg->low_snr_threshold_dbm = atoi(buf);
		else if (!strcmp(k, "interval_s")) cfg->interval_s = atoi(buf);
		else if (!strcmp(k, "report_timeout_s")) cfg->report_timeout_s = atoi(buf);
		else if (!strcmp(k, "strikes")) cfg->strikes = atoi(buf);
		else if (!strcmp(k, "blacklist_s")) cfg->blacklist_s = atoi(buf);
		else if (!strcmp(k, "bus_port")) cfg->bus_port = atoi(buf);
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
	copy_str(c->mac, sizeof(c->mac), mac);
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
	(void)ctx;
	struct lookup_ctx *lc = priv;
	if (!obj || !obj->path || strncmp(obj->path, "hostapd.", 8) != 0)
		return;
	const char *name = obj->path + 8;
	if (!*name || lc->count >= MAX_IFACES)
		return;
	struct iface_entry *e = &lc->ifaces[lc->count++];
	memset(e, 0, sizeof(*e));
	e->id = obj->id;
	copy_str(e->name, sizeof(e->name), name);
}

static int notify_cb(struct ubus_context *ctx, struct ubus_object *obj,
		     struct ubus_request_data *req, const char *method,
		     struct blob_attr *msg)
{
	(void)ctx;
	(void)obj;
	(void)req;
	if (!msg || !method)
		return 0;
	/* Nested ubus calls below can reuse the notification buffer. */
	char method_buf[64] = "";
	copy_str(method_buf, sizeof(method_buf), method);
	method = method_buf;
	{
		enum { EV_IFNAME, EV_ADDR, EV_MAC, EV_REASON, EV_FRAME, EV_TARGET, __EV_MAX };
		static const struct blobmsg_policy evp[__EV_MAX] = {
			[EV_IFNAME] = { .name = "ifname", .type = BLOBMSG_TYPE_STRING },
			[EV_ADDR] = { .name = "address", .type = BLOBMSG_TYPE_STRING },
			[EV_MAC] = { .name = "mac", .type = BLOBMSG_TYPE_STRING },
			[EV_REASON] = { .name = "reason", .type = BLOBMSG_TYPE_INT32 },
			[EV_FRAME] = { .name = "frame", .type = BLOBMSG_TYPE_STRING },
			[EV_TARGET] = { .name = "target", .type = BLOBMSG_TYPE_STRING },
		};
		struct blob_attr *tb[__EV_MAX] = {0};
		blobmsg_parse(evp, __EV_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
		const char *ifname = tb[EV_IFNAME] ? blobmsg_get_string(tb[EV_IFNAME]) : NULL;
		const char *target = tb[EV_TARGET] ? blobmsg_get_string(tb[EV_TARGET]) : NULL;
		const char *addr = tb[EV_ADDR] ? blobmsg_get_string(tb[EV_ADDR]) :
			(tb[EV_MAC] ? blobmsg_get_string(tb[EV_MAC]) : NULL);
		const char *frame_hex = tb[EV_FRAME] ? blobmsg_get_string(tb[EV_FRAME]) : NULL;
		unsigned reason = tb[EV_REASON] ? blobmsg_get_u32(tb[EV_REASON]) : 0;
		char ifname_buf[IFNAMSIZ] = "";
		char addr_buf[18] = "";
		if (ifname) {
			if (strlen(ifname) >= sizeof(ifname_buf))
				return 0;
			copy_str(ifname_buf, sizeof(ifname_buf), ifname);
			ifname = ifname_buf;
		} else if (target) {
			unsigned int b[6];
			char extra[2];
			if (sscanf(target, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
				   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], extra) == 6 &&
			    b[0] <= 0xff && b[1] <= 0xff && b[2] <= 0xff &&
			    b[3] <= 0xff && b[4] <= 0xff && b[5] <= 0xff) {
				unsigned char bssid[6] = {
					(unsigned char)b[0], (unsigned char)b[1],
					(unsigned char)b[2], (unsigned char)b[3],
					(unsigned char)b[4], (unsigned char)b[5]
				};
				iface_for_bssid(bssid, ifname_buf, sizeof(ifname_buf));
				if (ifname_buf[0])
					ifname = ifname_buf;
			}
		}
		if (addr) {
			if (strlen(addr) >= sizeof(addr_buf))
				return 0;
			copy_str(addr_buf, sizeof(addr_buf), addr);
			addr = addr_buf;
		}
		if (ifname && addr && frame_hex && !strcmp(method, "wavetail-auth")) {
			relay_wavetail_auth(ifname, addr, frame_hex);
			return 0;
		}
		if (ifname && addr) {
			struct client_state *cs = find_client(addr, false);
			if (cs)
				copy_str(cs->iface, sizeof(cs->iface), ifname);
		}
		if (ifname && addr &&
		    (!strcmp(method, "sta_authorized") || !strcmp(method, "sta-authorized"))) {
			uint64_t authorized_ms = now_ms();
			/* Port-authorized transition: report immediately (bypass the
			 * poll dedup) so the controller stops re-sending M1. For a
			 * controller-handshake FT reassociation hostapd derived the
			 * target-BSS TK; hand it to the controller first. */
			if (ifname_is_keyed(ifname)) {
				char tk[33], suite[8], aa[18];
				bool ft = sta_uses_ft(ifname, addr);
				if (query_sta_key(ifname, addr, tk, sizeof(tk), suite,
						  sizeof(suite), aa, sizeof(aa)))
					post_keyed_tk(ifname, addr, tk, suite, aa, ft);
			}
			post_assoc(ifname, addr, true, true, false, false, 0, authorized_ms);
		}
		if (ifname && addr && !strcmp(method, "assoc")) {
			/* Report every new association promptly: keyed BSSes need
			 * M1 without waiting for the 30s poll; all BSSes need an
			 * accurate assoc_at for auth-latency telemetry. */
			assoc_schedule_post(ifname, addr);
		}
		if (ifname && addr && (!strcmp(method, "probe") || !strcmp(method, "auth") ||
			       !strcmp(method, "assoc"))) {
			fetch_pmksa_on_demand(ifname, addr);
		}
		if (ifname && (!strcmp(method, "probe") || !strcmp(method, "auth") ||
			       !strcmp(method, "assoc")) &&
		    !ifname_is_splitmac(ifname)) {
			eapol_activate_iface(ifname);
		} else if (ifname && (!strcmp(method, "disassoc") ||
				      !strcmp(method, "deauth") ||
				      !strcmp(method, "local-deauth") ||
				      !strcmp(method, "inactive-deauth") ||
				      !strcmp(method, "sta-disassoc") ||
				      !strcmp(method, "sta-deauth") ||
				      !strcmp(method, "sta_disassoc") ||
				      !strcmp(method, "sta_deauth"))) {
			if (addr) {
				ondemand_pmksa_forget(ifname, addr);
				post_disconnect(ifname, addr, reason);
			}
			eapol_deactivate_if_idle(ifname);
		}
	}
	if (!strcmp(method, "sta_authorized") || !strcmp(method, "sta-authorized")) {
		// A client just associated+authorized: the ARP snooper will
		// pick up its IP the moment it ARPs for anything. Ask the
		// main loop to flush bindings immediately rather than on
		// the next 30s tick.
		g_bindings_dirty = 1;
		return 0;
	}
	if (!strcmp(method, "beacon-report")) {
		enum { BR_ADDR, BR_REPORT, BR_RCPI, BR_RSNI, BR_BSSID, __BR_MAX };
		static const struct blobmsg_policy p[__BR_MAX] = {
			[BR_ADDR] = { .name = "address", .type = BLOBMSG_TYPE_STRING },
			[BR_REPORT] = { .name = "report", .type = BLOBMSG_TYPE_STRING },
			[BR_RCPI] = { .name = "rcpi", .type = BLOBMSG_TYPE_INT16 },
			[BR_RSNI] = { .name = "rsni", .type = BLOBMSG_TYPE_INT16 },
			[BR_BSSID] = { .name = "bssid", .type = BLOBMSG_TYPE_STRING },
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
		 /* Measured-BSS observation for visibility/localization: the
		  * report's bssid is the BSS the client HEARD (not ours). */
		if (tb[BR_BSSID] && tb[BR_RCPI]) {
			/* ubus notifications identify the subscriber object, not the
			 * sender, so resolve the reporting BSS via the client's cached
			 * serving iface (fallback: first hostapd iface; the controller
			 * keys observations by client). */
			const char *rep_if = NULL;
			struct client_state *cs = find_client(mac, false);
			if (cs && cs->iface[0])
				rep_if = cs->iface;
			if (rep_if)
				queue_beacon_obs(rep_if, mac,
						 blobmsg_get_string(tb[BR_BSSID]),
						 (int)blobmsg_get_u16(tb[BR_RCPI]),
						 tb[BR_RSNI] ? (int)blobmsg_get_u16(tb[BR_RSNI]) : 0);
		}
	}
	if (!strcmp(method, "range-report")) {
		enum { RR_ADDR, RR_REP_MODE, RR_RANGES, __RR_MAX };
		static const struct blobmsg_policy p[__RR_MAX] = {
			[RR_ADDR] = { .name = "address", .type = BLOBMSG_TYPE_STRING },
			[RR_REP_MODE] = { .name = "rep-mode", .type = BLOBMSG_TYPE_INT16 },
			[RR_RANGES] = { .name = "ranges", .type = BLOBMSG_TYPE_ARRAY },
		};
		struct blob_attr *tb[__RR_MAX] = {0};
		blobmsg_parse(p, __RR_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
		if (!tb[RR_ADDR])
			return 0;
		char cmac[18];
		if (!bss_obs_mac(blobmsg_get_string(tb[RR_ADDR]), cmac))
			return 0;
		const char *rep_if = NULL;
		struct client_state *cs = find_client(cmac, false);
		if (cs && cs->iface[0])
			rep_if = cs->iface;
		else if (g_iface_count)
			rep_if = g_ifaces[0].name;
		wavetail_RangeReport rmsg = wavetail_RangeReport_init_zero;
		copy_str(rmsg.client, sizeof(rmsg.client), cmac);
		if (rep_if)
			copy_str(rmsg.iface, sizeof(rmsg.iface), rep_if);
		rmsg.report_mode = tb[RR_REP_MODE] ? blobmsg_get_u16(tb[RR_REP_MODE]) : 0;
		if (tb[RR_RANGES] && blobmsg_type(tb[RR_RANGES]) == BLOBMSG_TYPE_ARRAY) {
			struct blob_attr *cur;
			int rem;
			blobmsg_for_each_attr(cur, tb[RR_RANGES], rem) {
				if (blobmsg_type(cur) != BLOBMSG_TYPE_TABLE)
					continue;
				enum { RG_BSSID, RG_RANGE, RG_EXP, __RG_MAX };
				static const struct blobmsg_policy rp[__RG_MAX] = {
					[RG_BSSID] = { .name = "bssid", .type = BLOBMSG_TYPE_STRING },
					[RG_RANGE] = { .name = "range", .type = BLOBMSG_TYPE_INT32 },
					[RG_EXP] = { .name = "max-error-exp", .type = BLOBMSG_TYPE_INT32 },
				};
				struct blob_attr *rt[__RG_MAX] = {0};
				blobmsg_parse(rp, __RG_MAX, rt, blobmsg_data(cur),
					      blobmsg_data_len(cur));
				if (!rt[RG_BSSID] || !rt[RG_RANGE])
					continue;
				char bssid[18];
				if (!bss_obs_mac(blobmsg_get_string(rt[RG_BSSID]), bssid))
					continue;
				uint32_t distance_mm =
					range_raw_to_mm(blobmsg_get_u32(rt[RG_RANGE]));
				uint32_t error_mm = rt[RG_EXP]
					? range_error_exp_to_mm(blobmsg_get_u32(rt[RG_EXP])) : 0;
				if (!range_obs_valid(distance_mm, error_mm))
					continue;
				if (rmsg.ranges_count >= (pb_size_t)(sizeof(rmsg.ranges) /
								    sizeof(rmsg.ranges[0])))
					break;
				wavetail_RangeObs *o = &rmsg.ranges[rmsg.ranges_count++];
				copy_str(o->bssid, sizeof(o->bssid), bssid);
				o->distance_mm = distance_mm;
				o->error_mm = error_mm;
				copy_str(o->method, sizeof(o->method), "ftm");
			}
		}
		if (rmsg.ranges_count == 0 && rmsg.report_mode == 0)
			return 0;
		for (int ci = 0; ci < g_cfg.controller_count; ci++)
			agent_bus_request_pb_to(ci, "POST", "/v1/agent/range-report",
						&rmsg, wavetail_RangeReport_fields,
						NULL, NULL);
	}
	return 0;
}

/* hostapd BSS objects are recreated on wireless apply. The agent is
 * single-threaded; track subscriptions explicitly so a busy uloop or a
 * missed ubus.object.add event cannot leave a BSS unsubscribed. */
#define MAX_HOSTAPD_SUBS 64
static uint32_t g_hostapd_subs[MAX_HOSTAPD_SUBS];
static int g_hostapd_subs_n;

static bool hostapd_sub_known(uint32_t id)
{
	for (int i = 0; i < g_hostapd_subs_n; i++)
		if (g_hostapd_subs[i] == id)
			return true;
	return false;
}

static void hostapd_sub_add(uint32_t id)
{
	if (hostapd_sub_known(id) || g_hostapd_subs_n >= MAX_HOSTAPD_SUBS)
		return;
	g_hostapd_subs[g_hostapd_subs_n++] = id;
}

static void hostapd_sub_forget(uint32_t id)
{
	for (int i = 0; i < g_hostapd_subs_n; i++) {
		if (g_hostapd_subs[i] == id) {
			g_hostapd_subs[i] = g_hostapd_subs[--g_hostapd_subs_n];
			return;
		}
	}
}

static void hostapd_sub_lookup_cb(struct ubus_context *ctx,
				  struct ubus_object_data *obj, void *priv)
{
	(void)ctx;
	(void)priv;
	if (!obj || !obj->path || strncmp(obj->path, "hostapd.", 8) != 0)
		return;
	if (hostapd_sub_known(obj->id))
		return;
	if (ubus_subscribe(g_ubus, &g_sub, obj->id) == 0)
		hostapd_sub_add(obj->id);
}

static void hostapd_sub_rescan(void)
{
	if (!g_ubus)
		return;
	ubus_lookup(g_ubus, NULL, hostapd_sub_lookup_cb, NULL);
}

static void hostapd_sub_event_cb(struct ubus_context *ctx,
				 struct ubus_event_handler *ev,
				 const char *type, struct blob_attr *msg)
{
	(void)ctx;
	(void)ev;
	enum { EV_ID, EV_PATH, __EV_MAX };
	static const struct blobmsg_policy p[__EV_MAX] = {
		[EV_ID] = { .name = "id", .type = BLOBMSG_TYPE_INT32 },
		[EV_PATH] = { .name = "path", .type = BLOBMSG_TYPE_STRING },
	};
	struct blob_attr *tb[__EV_MAX] = {0};
	if (!msg || !type)
		return;
	blobmsg_parse(p, __EV_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
	if (!tb[EV_ID])
		return;
	uint32_t id = blobmsg_get_u32(tb[EV_ID]);
	if (!strcmp(type, "ubus.object.add")) {
		if (!tb[EV_PATH])
			return;
		const char *path = blobmsg_get_string(tb[EV_PATH]);
		if (!path || strncmp(path, "hostapd.", 8) != 0 || !path[8])
			return;
		if (hostapd_sub_known(id))
			return;
		if (ubus_subscribe(g_ubus, &g_sub, id) == 0)
			hostapd_sub_add(id);
	} else if (!strcmp(type, "ubus.object.remove")) {
		hostapd_sub_forget(id);
	}
}

struct status_ctx {
	char bssid[32];
	char ssid[64];
	uint32_t op_class;
	uint32_t channel;
};

static void status_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	(void)type;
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
	if (tb[ST_BSSID]) copy_str(sc->bssid, sizeof(sc->bssid), blobmsg_get_string(tb[ST_BSSID]));
	if (tb[ST_SSID]) copy_str(sc->ssid, sizeof(sc->ssid), blobmsg_get_string(tb[ST_SSID]));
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
	(void)type;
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

	enum { C_SIGNAL, C_RRM, C_AUTHORIZED, C_ASSOC, __C_MAX };
	static const struct blobmsg_policy cp[__C_MAX] = {
		[C_SIGNAL] = { .name = "signal", .type = BLOBMSG_TYPE_INT32 },
		[C_RRM] = { .name = "rrm", .type = BLOBMSG_TYPE_ARRAY },
		[C_AUTHORIZED] = { .name = "authorized", .type = BLOBMSG_TYPE_BOOL },
		[C_ASSOC] = { .name = "assoc", .type = BLOBMSG_TYPE_BOOL },
	};
	struct blob_attr *cattr;
	int rem;
	time_t now = time(NULL);
	/* Copy everything out of the ubus message before invoking any nested
	 * ubus method: libubus reuses its receive buffer, invalidating msg and
	 * the blobmsg iteration cursor for the next callback call. */
	struct polled_client {
		char mac[18];
		bool authorized;
		bool assoc;
		bool has_signal;
		int32_t signal;
		bool rrm;
	};
	static struct polled_client polled[MAX_CLIENTS];
	int polled_n = 0;
	blobmsg_for_each_attr(cattr, tb[CL_CLIENTS], rem) {
		if (blobmsg_type(cattr) != BLOBMSG_TYPE_TABLE)
			continue;
		const char *mac_attr = blobmsg_name(cattr);
		if (!mac_attr || !*mac_attr)
			continue;
		if (polled_n >= MAX_CLIENTS)
			break;
		struct polled_client *pc = &polled[polled_n++];
		copy_str(pc->mac, sizeof(pc->mac), mac_attr);
		struct blob_attr *c[__C_MAX] = {0};
		blobmsg_parse(cp, __C_MAX, c, blobmsg_data(cattr), blobmsg_len(cattr));
		pc->authorized = c[C_AUTHORIZED] ? blobmsg_get_bool(c[C_AUTHORIZED]) : false;
		pc->assoc = !c[C_ASSOC] || blobmsg_get_bool(c[C_ASSOC]);
		pc->has_signal = c[C_SIGNAL] != NULL;
		pc->signal = pc->has_signal ? (int32_t)blobmsg_get_u32(c[C_SIGNAL]) : 0;
		pc->rrm = client_rrm_capable(c[C_RRM]);
	}
	for (int pi = 0; pi < polled_n; pi++) {
		struct polled_client *pc = &polled[pi];
		/* Only associated stations can receive an injected M1;
		 * 802.11-2020 11.3.5.3 p) starts the 4-way handshake after
		 * association success, and an authenticated-but-unassociated
		 * STA would be dropped by the driver before the kernel station
		 * exists. */
		if (!pc->assoc)
			continue;
		post_assoc(cc->iface, pc->mac, pc->authorized, false, false, false, 0, 0);
		struct client_state *st = find_client(pc->mac, pc->rrm);
		if (st) {
			st->last_seen = now;
			copy_str(st->iface, sizeof(st->iface), cc->iface);
			st->weak = g_cfg.all_clients ||
				(pc->has_signal &&
				 pc->signal <= g_cfg.low_snr_threshold_dbm);
		}
		if (!pc->rrm || !st)
			continue;
		if (!g_cfg.all_clients && (!pc->has_signal || pc->signal > g_cfg.low_snr_threshold_dbm))
			continue;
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
		send_beacon_req(iface_id, cc, pc->mac);
	}
	/* Poll-based disconnect fallback: a station that disappeared from this
	 * BSS since the previous poll was not caught by a ubus event (or the
	 * hostapd build doesn't emit one). Report with reason 0/unknown. */
	for (int i = 0; i < g_seen_clients_n; ) {
		if (!strcmp(g_seen_clients[i].iface, cc->iface)) {
			bool found = false;
			for (int j = 0; j < polled_n; j++) {
				if (!strcasecmp(g_seen_clients[i].mac, polled[j].mac)) {
					found = true;
					break;
				}
			}
			if (!found) {
				post_disconnect(cc->iface, g_seen_clients[i].mac, 0);
				g_seen_clients[i] = g_seen_clients[--g_seen_clients_n];
				continue;
			}
		}
		i++;
	}
	for (int j = 0; j < polled_n; j++) {
		bool found = false;
		for (int i = 0; i < g_seen_clients_n; i++) {
			if (!strcmp(g_seen_clients[i].iface, cc->iface) &&
			    !strcasecmp(g_seen_clients[i].mac, polled[j].mac)) {
				found = true;
				break;
			}
		}
		if (!found && g_seen_clients_n < MAX_SEEN_CLIENTS) {
			copy_str(g_seen_clients[g_seen_clients_n].iface,
				 sizeof(g_seen_clients[0].iface), cc->iface);
			copy_str(g_seen_clients[g_seen_clients_n].mac,
				 sizeof(g_seen_clients[0].mac), polled[j].mac);
			g_seen_clients_n++;
		}
	}
}


/* Minimal RFC 5880 async BFD responder for AP <-> controller liveness. */
#define BFD_MAX_SESSIONS 8

struct bfd_session {
	struct sockaddr_storage peer;
	socklen_t peerlen;
	int family;
	uint32_t local_disc;
	uint32_t remote_disc;
	uint8_t remote_state;
	uint8_t local_state;
	uint8_t detect_mult;
	uint32_t remote_tx_usec;
	uint32_t remote_rx_usec;
	uint64_t last_rx_ms;
	uint64_t next_tx_ms;
	uint64_t last_report_ms;
	bool effective_active;
	bool ever_active;
	uint64_t stable_since_ms;
};

static struct bfd_session g_bfd[BFD_MAX_SESSIONS];
static int g_bfd_count;
static int g_bfd_fd4 = -1;
static int g_bfd_fd6 = -1;
static uint32_t g_bfd_disc_seq;
static pthread_mutex_t g_bfd_lock = PTHREAD_MUTEX_INITIALIZER;
#define BFD_STABILITY_MS 30000
struct ctrl_uplink_health {
	char ip[128];
	bool healthy;
};
static struct ctrl_uplink_health g_ctrl_health[8];
static int g_ctrl_health_n;

static bool controller_uplink_healthy(const char *ip)
{
	for (int i = 0; i < g_ctrl_health_n; i++) {
		if (!strcmp(g_ctrl_health[i].ip, ip))
			return g_ctrl_health[i].healthy;
	}
	return true;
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

static void bfd_shutdown_cb(int sig);
static void bfd_shutdown_exec(struct uloop_timeout *t);
static void bfd_send_admin_down(struct bfd_session *s);
static void l2tun_peers_admin_down(void);
static struct uloop_timeout g_shutdown_timer;

static void bfd_peer_string(const struct bfd_session *s, char *out, size_t outlen)
{
	if (s->family == AF_INET6) {
		const struct sockaddr_in6 *p = (const struct sockaddr_in6 *)&s->peer;
		inet_ntop(AF_INET6, &p->sin6_addr, out, outlen);
	} else {
		const struct sockaddr_in *p = (const struct sockaddr_in *)&s->peer;
		inet_ntop(AF_INET, &p->sin_addr, out, outlen);
	}
}

static bool bfd_same_peer(const struct sockaddr_storage *a,
			  const struct sockaddr_storage *b)
{
	if (a->ss_family != b->ss_family)
		return false;
	if (a->ss_family == AF_INET6) {
		const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
		const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
		return !memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr));
	}
	if (a->ss_family == AF_INET) {
		const struct sockaddr_in *x = (const struct sockaddr_in *)a;
		const struct sockaddr_in *y = (const struct sockaddr_in *)b;
		return x->sin_addr.s_addr == y->sin_addr.s_addr;
	}
	return false;
}

static void bfd_set_peer_port(struct sockaddr_storage *peer)
{
	if (peer->ss_family == AF_INET6)
		((struct sockaddr_in6 *)peer)->sin6_port = htons(3784);
	else if (peer->ss_family == AF_INET)
		((struct sockaddr_in *)peer)->sin_port = htons(3784);
}

static void bfd_send(struct bfd_session *s, bool final)
{
	uint8_t pkt[24];
	bfd_pkt_encode(pkt, s->local_state, final, s->local_disc, s->remote_disc,
		       3, BFD_TX_USEC, BFD_TX_USEC);
	int fd = s->family == AF_INET6 ? g_bfd_fd6 : g_bfd_fd4;
	if (fd >= 0)
		sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&s->peer, s->peerlen);
	s->next_tx_ms = now_ms() + BFD_TX_USEC / 1000;
}

static void l2tun_update_peer_active(const char *ip, bool active)
{
	DIR *d = opendir("/sys/class/net");
	if (!d) return;
	struct dirent *ent;
	while ((ent = readdir(d)) != NULL) {
		if (strncmp(ent->d_name, "l2tun", 5) != 0)
			continue;
		char capability[320];
		snprintf(capability, sizeof(capability), "/sys/class/net/%.15s/protection", ent->d_name);
		if (access(capability, F_OK) != 0)
			continue; /* legacy modules would replace the entire peer */
		for (int idx = 0; idx < 2; idx++) {
			char path[160], line[512];
			snprintf(path, sizeof(path), "/sys/class/net/%.15s/peer%d", ent->d_name, idx);
			FILE *f = fopen(path, "r");
			if (!f) continue;
			if (!fgets(line, sizeof(line), f)) { fclose(f); continue; }
			fclose(f);
			char *dst = strstr(line, "dstip=");
			if (!dst) continue;
			dst += 6;
			char peer[128];
			size_t n = 0;
			while (dst[n] && dst[n] != ' ' && dst[n] != '\n' && n + 1 < sizeof(peer)) {
				peer[n] = dst[n];
				n++;
			}
			peer[n] = 0;
			if (strcmp(peer, ip) != 0)
				continue;
			f = fopen(path, "w");
			if (f) {
				int written = fprintf(f, "active=%d\n", active ? 1 : 0);
				if (fclose(f) || written < 0)
					fprintf(stderr, "cannot update tunnel peer state for %s\n", ip);
			}
		}
	}
	closedir(d);
}

static void bfd_recompute_peers(void)
{
	uint64_t now = now_ms();
	for (int i = 0; i < g_bfd_count; i++) {
		struct bfd_session *s = &g_bfd[i];
		char ip[INET6_ADDRSTRLEN];
		bfd_peer_string(s, ip, sizeof(ip));
		bool desired = s->local_state == BFD_STATE_UP &&
			       controller_uplink_healthy(ip);
		if (!desired) {
			s->stable_since_ms = 0;
			if (s->effective_active) {
				s->effective_active = false;
				l2tun_update_peer_active(ip, false);
				s->last_report_ms = 0;
			}
			continue;
		}
		if (s->effective_active)
			continue;
		if (!s->ever_active) {
			s->effective_active = true;
			s->ever_active = true;
			s->stable_since_ms = 0;
			l2tun_update_peer_active(ip, true);
			s->last_report_ms = 0;
		} else if (s->stable_since_ms == 0) {
			/* Recovered peer: hold sticky on the survivor for a
			 * stability window before rehashing clients back. */
			s->stable_since_ms = now;
		} else if (now - s->stable_since_ms >= BFD_STABILITY_MS) {
			s->effective_active = true;
			s->stable_since_ms = 0;
			l2tun_update_peer_active(ip, true);
			s->last_report_ms = 0;
		}
	}
}

static void bfd_force_rebalance(void)
{
	for (int i = 0; i < g_bfd_count; i++) {
		struct bfd_session *s = &g_bfd[i];
		char ip[INET6_ADDRSTRLEN];
		bfd_peer_string(s, ip, sizeof(ip));
		bool desired = s->local_state == BFD_STATE_UP &&
			       controller_uplink_healthy(ip);
		if (desired) {
			bool changed = !s->effective_active;
			s->effective_active = true;
			s->ever_active = true;
			s->stable_since_ms = 0;
			l2tun_update_peer_active(ip, true);
			if (changed) {
				s->last_report_ms = 0;
			}
		} else {
			bool changed = s->effective_active;
			s->effective_active = false;
			s->stable_since_ms = 0;
			l2tun_update_peer_active(ip, false);
			if (changed) s->last_report_ms = 0;
		}
	}
}

static void bfd_set_state(struct bfd_session *s, uint8_t new_state)
{
	if (s->local_state == new_state)
		return;
	char ip[INET6_ADDRSTRLEN];
	bfd_peer_string(s, ip, sizeof(ip));
	fprintf(stderr, "bfd peer %s state %s -> %s\n", ip,
		bfd_state_name(s->local_state), bfd_state_name(new_state));
	s->local_state = new_state;
	/* Gate l2tun peer active state on effective health (BFD + controller
	 * uplink health + recovery stability hysteresis). */
	bfd_recompute_peers();
}

static void bfd_recv_fd(int fd)
{
	uint8_t pkt[128];
	struct sockaddr_storage src;
	socklen_t slen = sizeof(src);
	for (;;) {
		slen = sizeof(src);
		memset(&src, 0, sizeof(src));
		ssize_t n = recvfrom(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&src, &slen);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			break;
		}
		struct bfd_pkt bp;
		if (!bfd_pkt_decode(pkt, (size_t)n, &bp))
			continue;
		uint32_t my_disc = bp.my_disc;
		uint32_t your_disc = bp.your_disc;
		uint8_t remote_state = bp.state;
		bool poll = bp.poll;
		struct bfd_session *s = NULL;
		for (int i = 0; i < g_bfd_count; i++) {
			if (bfd_same_peer(&g_bfd[i].peer, &src)) {
				s = &g_bfd[i];
				/* Controller bfdd may restart with a new ephemeral
				 * source port. Re-key the session to the current
				 * port instead of leaking a stale session per
				 * restart until the fixed table fills up. */
				memcpy(&s->peer, &src, slen);
				s->peerlen = slen;
				bfd_set_peer_port(&s->peer);
				break;
			}
		}
		if (!s) {
			if (g_bfd_count >= BFD_MAX_SESSIONS)
				continue;
			s = &g_bfd[g_bfd_count++];
			memset(s, 0, sizeof(*s));
			memcpy(&s->peer, &src, slen);
			s->peerlen = slen;
			s->family = src.ss_family;
			bfd_set_peer_port(&s->peer);
			s->local_disc = ++g_bfd_disc_seq;
			if (!s->local_disc) s->local_disc = ++g_bfd_disc_seq;
			s->local_state = BFD_STATE_DOWN;
		}
		if (your_disc != 0 && your_disc != s->local_disc)
			continue;
		s->remote_disc = my_disc;
		s->remote_state = remote_state;
		s->detect_mult = bp.detect_mult;
		s->remote_tx_usec = bp.desired_tx_usec;
		s->remote_rx_usec = bp.required_rx_usec;
		s->last_rx_ms = now_ms();
		uint8_t old_state = s->local_state;
		bfd_set_state(s, bfd_state_transition(s->local_state, remote_state));
		if (poll || old_state != s->local_state)
			bfd_send(s, poll);
	}
}

static void bfd_tick(void)
{
	uint64_t now = now_ms();
	bfd_recompute_peers();
	for (int i = 0; i < g_bfd_count; i++) {
		struct bfd_session *s = &g_bfd[i];
		uint32_t detect_ms = bfd_detect_ms(s->detect_mult, s->remote_tx_usec);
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

static void bfd_report_pending(void)
{
	struct {
		char ip[INET6_ADDRSTRLEN];
		bool active;
	} reports[BFD_MAX_SESSIONS];
	int n = 0;
	uint64_t now = now_ms();
	pthread_mutex_lock(&g_bfd_lock);
	for (int i = 0; i < g_bfd_count && n < BFD_MAX_SESSIONS; i++) {
		struct bfd_session *s = &g_bfd[i];
		if (s->last_report_ms && now - s->last_report_ms < 10000)
			continue;
		bfd_peer_string(s, reports[n].ip, sizeof(reports[n].ip));
		reports[n].active = s->effective_active;
		s->last_report_ms = now;
		n++;
	}
	pthread_mutex_unlock(&g_bfd_lock);
	for (int i = 0; i < n; i++)
		post_bfd_state(reports[i].ip, reports[i].active);
}

static void *bfd_thread_main(void *arg)
{
	(void)arg;
	struct pollfd pfds[2];
	int nf = 0;
	if (g_bfd_fd4 >= 0) {
		pfds[nf].fd = g_bfd_fd4;
		pfds[nf].events = POLLIN;
		nf++;
	}
	if (g_bfd_fd6 >= 0) {
		pfds[nf].fd = g_bfd_fd6;
		pfds[nf].events = POLLIN;
		nf++;
	}
	for (;;) {
		if (nf)
			poll(pfds, (nfds_t)nf, 50);
		else
			usleep(50000);
		pthread_mutex_lock(&g_bfd_lock);
		for (int i = 0; i < nf; i++)
			if (pfds[i].revents & POLLIN)
				bfd_recv_fd(pfds[i].fd);
		bfd_tick();
		pthread_mutex_unlock(&g_bfd_lock);
	}
	return NULL;
}

static int bfd_open(int family)
{
	int fd = socket(family, SOCK_DGRAM, 0);
	if (fd < 0) {
		fprintf(stderr, "bfd socket failed: %s\n", strerror(errno));
		return -1;
	}
	int flags = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	int ttl = 255;
	if (family == AF_INET6) {
		int v6only = 1;
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
		setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof(ttl));
		struct sockaddr_in6 addr = {0};
		addr.sin6_family = AF_INET6;
		addr.sin6_addr = in6addr_any;
		addr.sin6_port = htons(3784);
		if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
			fprintf(stderr, "bfd bind 3784 (v6) failed: %s\n", strerror(errno));
			close(fd);
			return -1;
		}
	} else {
		setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
		struct sockaddr_in addr = {0};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_ANY);
		addr.sin_port = htons(3784);
		if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
			fprintf(stderr, "bfd bind 3784 failed: %s\n", strerror(errno));
			close(fd);
			return -1;
		}
	}
	return fd;
}

static void bfd_init(void)
{
	if (!g_cfg.bfd_enabled)
		return;
	g_bfd_fd4 = bfd_open(AF_INET);
	g_bfd_fd6 = bfd_open(AF_INET6);
	if (g_bfd_fd4 < 0 && g_bfd_fd6 < 0)
		return;
	pthread_t tid;
	if (pthread_create(&tid, NULL, bfd_thread_main, NULL) == 0)
		pthread_detach(tid);
}


static uint64_t g_last_profile_hash;
static bool g_profile_checked;

static void apply_controller_uplinks(json_object *root)
{
	json_object *obj = NULL;
	if (!root || !json_object_object_get_ex(root, "controller_uplinks", &obj) ||
	    !obj || json_object_get_type(obj) != json_type_object)
		return;
	struct ctrl_uplink_health next[8];
	int nn = 0;
	json_object_object_foreach(obj, key, val) {
		if (!key || !val || nn >= (int)(sizeof(next) / sizeof(next[0])))
			continue;
		copy_str(next[nn].ip, sizeof(next[nn].ip), key);
		next[nn].healthy = json_object_get_boolean(val);
		nn++;
	}
	bool changed = nn != g_ctrl_health_n;
	if (!changed) {
		for (int i = 0; i < nn; i++) {
			if (strcmp(next[i].ip, g_ctrl_health[i].ip) ||
			    next[i].healthy != g_ctrl_health[i].healthy) {
				changed = true;
				break;
			}
		}
	}
	if (!changed)
		return;
	pthread_mutex_lock(&g_bfd_lock);
	g_ctrl_health_n = nn;
	memcpy(g_ctrl_health, next, sizeof(next[0]) * nn);
	bfd_recompute_peers();
	pthread_mutex_unlock(&g_bfd_lock);
}

static uint64_t fnv1a(const char *s)
{
	uint64_t h = 1469598103934665603ULL;
	for (; *s; s++) {
		h ^= (unsigned char)*s;
		h *= 1099511628211ULL;
	}
	return h;
}

static uint64_t fnv1a_mix(uint64_t h, const void *p, size_t n)
{
	const unsigned char *b = p;
	for (size_t i = 0; i < n; i++) {
		h ^= b[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static SSL_CTX *make_client_ctx(const char *ca, const char *cert, const char *key)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	if (!ctx) return NULL;
	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	if (!ca || SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1 ||
	    !cert || SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
	    !key || SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) {
		fprintf(stderr, "desired tls load failed: %s\n", ERR_error_string(ERR_get_error(), NULL));
		SSL_CTX_free(ctx);
		return NULL;
	}
	return ctx;
}

/* Bounded TCP connect: a stuck controller (unacked frames, dead path) must
 * never wedge the agent — it is single-threaded. */
static int tcp_connect_bounded(const char *host, const char *port)
{
	int fd = -1;
	struct addrinfo hints = {0}, *res = NULL;
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
		fprintf(stderr, "tls resolve failed: %s\n", host);
		return -1;
	}
	for (int pass = 0; pass < 2 && fd < 0; pass++)
	for (struct addrinfo *ai = res; ai && fd < 0; ai = ai->ai_next) {
		if (ai->ai_family != (pass ? AF_INET : AF_INET6)) continue;
		int sfd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (sfd < 0) continue;
		/* Small bus writes must not wait on Nagle +
		 * delayed-ACK (~40ms) per request. */
		int nodelay = 1;
		setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
		/* Keep TLS handshake segments below a 1500-MTU underlay so a
		 * large ClientHello (OpenSSL PQ key share) can still reach the
		 * controller before the underlay MTU has been applied. */
		int mss = 1400;
		setsockopt(sfd, IPPROTO_TCP, TCP_MAXSEG, &mss, sizeof(mss));
		int fl = fcntl(sfd, F_GETFL, 0);
		fcntl(sfd, F_SETFL, fl | O_NONBLOCK);
		int rc = connect(sfd, ai->ai_addr, ai->ai_addrlen);
		if (rc < 0 && errno == EINPROGRESS) {
			fd_set wf;
			FD_ZERO(&wf);
			FD_SET(sfd, &wf);
			struct timeval ctv = { .tv_sec = 5, .tv_usec = 0 };
			rc = select(sfd + 1, NULL, &wf, NULL, &ctv);
			if (rc > 0) {
				int soerr = 0;
				socklen_t sl = sizeof(soerr);
				getsockopt(sfd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
				rc = soerr ? -1 : 0;
			} else {
				rc = -1;
			}
		}
		if (rc == 0) {
			fcntl(sfd, F_SETFL, fl);
			fd = sfd;
		} else {
			close(sfd);
		}
	}
	freeaddrinfo(res);
	if (fd < 0) fprintf(stderr, "tls connect failed: %s\n", host);
	return fd;
}

static SSL *tls_client_setup(SSL_CTX *ctx, int fd, const char *host)
{
	struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	SSL *ssl = SSL_new(ctx);
	if (!ssl) return NULL;
	SSL_set_fd(ssl, fd);
	SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
	SSL_set_tlsext_host_name(ssl, host);
	struct in_addr v4;
	struct in6_addr v6;
	if (inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1) {
		X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
		X509_VERIFY_PARAM_set1_ip_asc(param, host);
	} else {
		SSL_set1_host(ssl, host);
	}
	if (SSL_connect(ssl) <= 0) {
		fprintf(stderr, "desired tls connect failed: %s\n", ERR_error_string(ERR_get_error(), NULL));
		SSL_free(ssl);
		return NULL;
	}
	return ssl;
}

static bool ssl_write_all(SSL *ssl, const void *buf, size_t len)
{
	const unsigned char *p = buf;
	while (len > 0) {
		int n = SSL_write(ssl, p, len > INT_MAX ? INT_MAX : (int)len);
		if (n <= 0)
			return false;
		p += n;
		len -= (size_t)n;
	}
	return true;
}

static bool ssl_read_exact(SSL *ssl, void *buf, size_t len)
{
	unsigned char *p = buf;
	while (len > 0) {
		int n = SSL_read(ssl, p, len > INT_MAX ? INT_MAX : (int)len);
		if (n <= 0)
			return false;
		p += n;
		len -= (size_t)n;
	}
	return true;
}

static bool ssl_read_delimited(SSL *ssl, unsigned char **out, size_t *out_len)
{
	unsigned char hdr[10];
	size_t hlen = 0, flen = 0;
	unsigned shift = 0;
	bool done = false;
	while (hlen < sizeof(hdr)) {
		if (!ssl_read_exact(ssl, &hdr[hlen], 1))
			return false;
		unsigned char b = hdr[hlen++];
		flen |= (size_t)(b & 0x7f) << shift;
		if (!(b & 0x80)) {
			done = true;
			break;
		}
		shift += 7;
	}
	if (!done || flen > 16u * 1024u * 1024u)
		return false;
	unsigned char *buf = malloc(hlen + flen);
	if (!buf)
		return false;
	memcpy(buf, hdr, hlen);
	if (flen && !ssl_read_exact(ssl, buf + hlen, flen)) {
		free(buf);
		return false;
	}
	*out = buf;
	*out_len = hlen + flen;
	return true;
}

/* Synchronous raw delimited-protobuf request on a dedicated TLS connection.
 * Used only for control-plane bootstrap/poll paths (desired, transport,
 * pstore); EAP/auth traffic uses the non-blocking multi-connection pool. */
static bool bus_sync_request(int controller_idx, const char *method,
			     const char *path, const void *req_msg,
			     const pb_msgdesc_t *req_fields, void *resp_msg,
			     const pb_msgdesc_t *resp_fields)
{
	if (controller_idx < 0 || controller_idx >= g_cfg.controller_count ||
	    !method || !path)
		return false;
	char host[256];
	controller_host_from_url(g_cfg.controllers[controller_idx], host, sizeof(host));
	if (!host[0])
		return false;
	char port[16];
	snprintf(port, sizeof(port), "%d", g_cfg.bus_port > 0 ? g_cfg.bus_port : 7446);
	SSL_CTX *ctx = make_client_ctx(g_cfg.ca, g_cfg.cert, g_cfg.key);
	if (!ctx)
		return false;
	int fd = tcp_connect_bounded(host, port);
	if (fd < 0) {
		SSL_CTX_free(ctx);
		return false;
	}
	SSL *ssl = tls_client_setup(ctx, fd, host);
	if (!ssl) {
		close(fd);
		SSL_CTX_free(ctx);
		return false;
	}
	bool ok = false;
	unsigned char *frame = NULL;
	unsigned char *rframe = NULL;
	size_t rlen = 0;
	wavetail_AgentBusMessage hello = wavetail_AgentBusMessage_init_zero;
	hello.which_kind = wavetail_AgentBusMessage_hello_tag;
	copy_str(hello.kind.hello.ap, sizeof(hello.kind.hello.ap), agent_ap_name());
	hello.kind.hello.proto = 1;
	size_t hsize = 0;
	if (!pb_get_encoded_size(&hsize, wavetail_AgentBusMessage_fields, &hello))
		goto out;
	frame = malloc(hsize + 10);
	if (!frame)
		goto out;
	pb_ostream_t hs = pb_ostream_from_buffer(frame, hsize + 10);
	if (!pb_encode_delimited(&hs, wavetail_AgentBusMessage_fields, &hello) ||
	    !ssl_write_all(ssl, frame, hs.bytes_written))
		goto out;
	free(frame); frame = NULL;
	if (!ssl_read_delimited(ssl, &rframe, &rlen))
		goto out;
	wavetail_AgentBusMessage hresp = wavetail_AgentBusMessage_init_zero;
	pb_istream_t hrs = pb_istream_from_buffer(rframe, rlen);
	bool hok = pb_decode_delimited(&hrs, wavetail_AgentBusMessage_fields, &hresp) &&
		   hresp.which_kind == wavetail_AgentBusMessage_hello_tag;
	pb_release(wavetail_AgentBusMessage_fields, &hresp);
	free(rframe); rframe = NULL;
	if (!hok)
		goto out;

	unsigned char *req_body = NULL;
	size_t req_body_len = 0;
	if (req_msg && req_fields) {
		if (!pb_get_encoded_size(&req_body_len, req_fields, req_msg))
			goto out;
		req_body = malloc(req_body_len ? req_body_len : 1);
		if (!req_body)
			goto out;
		pb_ostream_t ros = pb_ostream_from_buffer(req_body, req_body_len);
		if (!pb_encode(&ros, req_fields, req_msg)) {
			free(req_body);
			goto out;
		}
		req_body_len = ros.bytes_written;
	}
	static uint64_t sync_id;
	wavetail_AgentBusMessage req = wavetail_AgentBusMessage_init_zero;
	req.which_kind = wavetail_AgentBusMessage_request_tag;
	uint64_t req_id = ++sync_id;
	req.kind.request.id = req_id;
	copy_str(req.kind.request.method, sizeof(req.kind.request.method), method);
	copy_str(req.kind.request.path, sizeof(req.kind.request.path), path);
	req.kind.request.body_format = req_body ? 1 : 0;
	pb_bytes_array_t *ba = NULL;
	if (req_body_len) {
		ba = malloc(PB_BYTES_ARRAY_T_ALLOCSIZE(req_body_len));
		if (!ba) {
			free(req_body);
			goto out;
		}
		ba->size = (pb_size_t)req_body_len;
		memcpy(ba->bytes, req_body, req_body_len);
		req.kind.request.body = ba;
	}
	free(req_body);
	size_t rsize = 0;
	if (!pb_get_encoded_size(&rsize, wavetail_AgentBusMessage_fields, &req)) {
		free(ba);
		goto out;
	}
	frame = malloc(rsize + 10);
	if (!frame) {
		free(ba);
		goto out;
	}
	pb_ostream_t rs = pb_ostream_from_buffer(frame, rsize + 10);
	bool encoded = pb_encode_delimited(&rs, wavetail_AgentBusMessage_fields, &req);
	free(ba);
	if (!encoded || !ssl_write_all(ssl, frame, rs.bytes_written))
		goto out;
	free(frame); frame = NULL;
	/* The controller may drain queued pushes onto every new connection,
	 * including this short-lived sync one.  Handle and acknowledge any
	 * Push frames until the Response matching our request arrives. */
	for (;;) {
		if (!ssl_read_delimited(ssl, &rframe, &rlen))
			goto out;
		wavetail_AgentBusMessage resp = wavetail_AgentBusMessage_init_zero;
		pb_istream_t rrs = pb_istream_from_buffer(rframe, rlen);
		if (!pb_decode_delimited(&rrs, wavetail_AgentBusMessage_fields, &resp)) {
			pb_release(wavetail_AgentBusMessage_fields, &resp);
			goto out;
		}
		if (resp.which_kind == wavetail_AgentBusMessage_push_tag) {
			uint64_t pid = resp.kind.push.id;
			const char *ppath = resp.kind.push.path[0] ?
					    resp.kind.push.path : NULL;
			uint32_t pfmt = resp.kind.push.body_format;
			size_t plen = resp.kind.push.body ? resp.kind.push.body->size : 0;
			char *pbody = malloc(plen + 1);
			bool handled = false;
			if (pbody) {
				if (plen)
					memcpy(pbody, resp.kind.push.body->bytes, plen);
				pbody[plen] = 0;
				if (ppath)
					handled = agent_push_cb(ppath, pfmt, pbody, plen);
				free(pbody);
			}
			pb_release(wavetail_AgentBusMessage_fields, &resp);
			free(rframe); rframe = NULL;
			wavetail_AgentBusMessage ack = wavetail_AgentBusMessage_init_zero;
			ack.which_kind = wavetail_AgentBusMessage_response_tag;
			ack.kind.response.id = pid;
			copy_str(ack.kind.response.status,
				 sizeof(ack.kind.response.status),
				 handled ? "200 OK" : "404 Not Found");
			size_t asize = 0;
			if (!pb_get_encoded_size(&asize, wavetail_AgentBusMessage_fields, &ack))
				goto out;
			frame = malloc(asize + 10);
			if (!frame)
				goto out;
			pb_ostream_t as = pb_ostream_from_buffer(frame, asize + 10);
			bool aok = pb_encode_delimited(&as, wavetail_AgentBusMessage_fields, &ack) &&
				   ssl_write_all(ssl, frame, as.bytes_written);
			free(frame); frame = NULL;
			if (!aok)
				goto out;
			continue;
		}
		if (resp.which_kind == wavetail_AgentBusMessage_response_tag &&
		    resp.kind.response.id == req_id) {
			if (!strncmp(resp.kind.response.status, "200", 3)) {
				if (!resp_fields || !resp_msg) {
					ok = true;
				} else if (resp.kind.response.body) {
					pb_istream_t bstream = pb_istream_from_buffer(
						resp.kind.response.body->bytes,
						resp.kind.response.body->size);
					ok = pb_decode(&bstream, resp_fields, resp_msg);
				}
			}
			pb_release(wavetail_AgentBusMessage_fields, &resp);
			free(rframe); rframe = NULL;
			break;
		}
		pb_release(wavetail_AgentBusMessage_fields, &resp);
		free(rframe); rframe = NULL;
	}
out:
	free(frame);
	free(rframe);
	SSL_free(ssl);
	close(fd);
	SSL_CTX_free(ctx);
	return ok;
}

static bool safe_ifaces(const char *s)
{
	if (!s || !*s || strlen(s) > 256) return false;
	for (const char *p = s; *p; p++) {
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' || *p == ','))
			return false;
	}
	return true;
}

static bool safe_value(const char *s)
{
	if (!s) return false;
	for (const char *p = s; *p; p++) {
		if (*p == '\'' || *p == '\n' || *p == '\r')
			return false;
	}
	return true;
}

static bool safe_ppsk_name(const char *s)
{
	size_t n;
	if (!s || !(n = strlen(s)) || n > 24)
		return false;
	for (const char *p = s; *p; p++) {
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' || *p == '.'))
			return false;
	}
	return true;
}

static bool safe_mac_addr(const char *s)
{
	if (!s || strlen(s) != 17)
		return false;
	for (int i = 0; i < 6; i++) {
		if (!isxdigit((unsigned char)s[i * 3]) ||
		    !isxdigit((unsigned char)s[i * 3 + 1]))
			return false;
		if (i < 5 && s[i * 3 + 2] != ':')
			return false;
	}
	if (!strcasecmp(s, "00:00:00:00:00:00") ||
	    !strcasecmp(s, "ff:ff:ff:ff:ff:ff"))
		return false;
	return true;
}

static bool safe_ppsk_key(const char *s)
{
	size_t n;
	if (!s || (n = strlen(s)) < 8 || n > 63)
		return false;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c == '|' || c == '\n' || c == '\r' || c < 0x20)
			return false;
	}
	return true;
}

/// Atomically write the per-BSS private-PSK file (wpa_psk_file or
/// sae_password_file). Returns true when at least one valid entry was
/// written; otherwise removes the file and returns false.
static bool write_private_psk_file(const char *sec, const char *kind,
				   json_object *arr, bool sae,
				   bool controller_handshake, const char *fallback_key,
				   char *out_path, size_t out_cap)
{
	char path[160], tmp[200];
	if (snprintf(path, sizeof(path), "/etc/wavetail/%s-%s.conf", kind, sec) >= (int)sizeof(path))
		return false;
	if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
		return false;
	if (out_path && out_cap)
		copy_str(out_path, out_cap, path);
	unlink(tmp);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd >= 0) {
		/* hostapd runs as the unprivileged 'network' user; its
		 * wpa_psk_file/sae_password_file must be group-readable or
		 * hostapd silently falls back to the shared passphrase. */
		struct group *gr = getgrnam("network");
		if (gr) {
			(void)fchown(fd, 0, gr->gr_gid);
			(void)fchmod(fd, 0640);
		} else {
			(void)fchmod(fd, 0644);
		}
	}
	FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
	if (fd >= 0 && !f)
		close(fd);
	if (!f) {
		unlink(tmp);
		return false;
	}
	size_t n = arr ? json_object_array_length(arr) : 0;
	int written = 0;
	int entries = 0;
	/* SAE has no implicit fallback once any wildcard sae_password exists;
	 * include the shared fallback key as the last candidate (written first
	 * because hostapd prepends file lines). */
	if (sae && fallback_key && safe_ppsk_key(fallback_key)) {
		if (fprintf(f, "%s\n", fallback_key) < 0)
			written = -1;
	}
	for (size_t i = 0; written >= 0 && i < n; i++) {
		json_object *e = json_object_array_get_idx(arr, i);
		if (!e || json_object_get_type(e) != json_type_object)
			continue;
		json_object *no = NULL, *mo = NULL, *ko = NULL, *vo = NULL;
		if (!json_object_object_get_ex(e, "name", &no) || !no ||
		    json_object_get_type(no) != json_type_string)
			continue;
		if (!json_object_object_get_ex(e, "key", &ko) || !ko ||
		    json_object_get_type(ko) != json_type_string)
			continue;
		const char *name = json_object_get_string(no);
		const char *key = json_object_get_string(ko);
		const char *mac = NULL;
		if (json_object_object_get_ex(e, "mac", &mo) && mo) {
			if (json_object_get_type(mo) != json_type_string)
				continue;
			mac = json_object_get_string(mo);
		}
		if (!safe_ppsk_name(name) || !safe_ppsk_key(key))
			continue;
		if (mac && !safe_mac_addr(mac))
			continue;
		int vlan = 0;
		if (json_object_object_get_ex(e, "vlan", &vo) && vo) {
			if (json_object_get_type(vo) != json_type_int)
				continue;
			vlan = json_object_get_int(vo);
		}
		if (vlan < 0 || vlan > 4094)
			vlan = 0;
		if (sae) {
			if (fprintf(f, "%s", key) < 0)
				break;
			if (mac && fprintf(f, "|mac=%s", mac) < 0)
				break;
			if (!controller_handshake && vlan > 0 &&
			    fprintf(f, "|vlanid=%d", vlan) < 0)
				break;
			if (fprintf(f, "|wavetail_name=%s\n", name) < 0)
				break;
		} else {
			if (fprintf(f, "keyid=%s", name) < 0)
				break;
			if (!controller_handshake && vlan > 0 &&
			    fprintf(f, " vlanid=%d", vlan) < 0)
				break;
			if (fprintf(f, " %s %s\n",
				    mac ? mac : "00:00:00:00:00:00", key) < 0)
				break;
		}
		written++;
		entries++;
	}
	bool ok = written >= 0 && !ferror(f);
	if (fclose(f) != 0)
		ok = false;
	if (ok && entries > 0) {
		if (rename(tmp, path) != 0) {
			unlink(tmp);
			ok = false;
		}
	} else {
		unlink(tmp);
		if (ok && entries == 0)
			unlink(path);
	}
	if (!ok) {
		fprintf(stderr, "multi profile %s private psk file write failed\n", sec);
		return false;
	}
	return entries > 0;
}

static int uci_get(const char *iface, const char *opt, char *out, size_t outlen)
{
	char cmd[512];
	fmt_buf(cmd, sizeof(cmd), "uci -q get wireless.%s.%s 2>/dev/null", iface, opt);
	FILE *f = popen(cmd, "r");
	if (!f) return -1;
	if (!fgets(out, (int)outlen, f)) {
		pclose(f);
		return -1;
	}
	char *nl = strchr(out, '\n');
	if (nl) *nl = 0;
	pclose(f);
	return 0;
}

/* DTIM period is a per-BSS (wifi-iface) hostapd option in OpenWrt; apply it
 * to each BSS section from the resolved profile. */
static void apply_profile_dtim(const char *iface, json_object *pf)
{
	if (!iface || !*iface || !safe_ifaces(iface))
		return;
	char cmd[256];
	if (!profile_dtim_uci_cmd(iface, pf, cmd, sizeof(cmd)))
		return;
	if (system(cmd) != 0)
		fprintf(stderr, "dtim %s failed\n", iface);
}

/// Apply radio-level settings (htmode, etc.) for each iface listed
/// in `ifaces` (e.g. "default_radio0" -> uci wireless.default_radio0's parent
/// device section is radio0 — netifd convention: <device> is the section the
/// iface's .device option names, but conventionally iface name == default_<dev>).
static void apply_radio_opts(const char *ifaces, json_object *pf)
{
	const char *htmode = json_get_string(pf, "htmode");
	char copy[256];
	copy_str(copy, sizeof(copy), ifaces);
	for (char *tok = strtok(copy, ","); tok; tok = strtok(NULL, ",")) {
		// iface "default_radio0" -> device "radio0"
		const char *dev = strstr(tok, "radio");
		if (!dev) continue;
		char cmd[256];
		if (htmode && *htmode && safe_value(htmode)) {
			fmt_buf(cmd, sizeof(cmd), "uci -q set wireless.%s.htmode='%s'", dev, htmode);
			if (system(cmd) != 0) fprintf(stderr, "htmode %s failed\n", dev);
		}
		// Older agents wrote dtim_period on the wifi-device; clean it up.
		fmt_buf(cmd, sizeof(cmd), "uci -q delete wireless.%s.dtim_period", dev);
		(void)system(cmd);
		json_object *o = NULL;
		if (json_object_object_get_ex(pf, "ofdma", &o) && o) {
			fmt_buf(cmd, sizeof(cmd), "uci -q set wireless.%s.he_ofdma='%d'",
				 dev, json_object_get_boolean(o) ? 1 : 0);
			(void)system(cmd);
		}
		if (json_object_object_get_ex(pf, "mu_mimo", &o) && o) {
			fmt_buf(cmd, sizeof(cmd), "uci -q set wireless.%s.he_mu_beamformer='%d'",
				 dev, json_object_get_boolean(o) ? 1 : 0);
			(void)system(cmd);
		}
		if (json_object_object_get_ex(pf, "airtime_fairness", &o) && o) {
			fmt_buf(cmd, sizeof(cmd), "uci -q set wireless.%s.airtime_fairness='%d'",
				 dev, json_object_get_boolean(o) ? 1 : 0);
			(void)system(cmd);
		}
		if (json_object_object_get_ex(pf, "beacon_interval", &o) && o) {
			int bi = json_object_get_int(o);
			if (bi >= 20 && bi <= 1000)
				fmt_buf(cmd, sizeof(cmd), "uci -q set wireless.%s.beacon_int='%d'", dev, bi),
				(void)system(cmd);
		}
	}
	(void)system("uci -q commit wireless");
}

static const char *uci_encryption_for(const char *enc)
{
	if (!enc || !*enc)
		return "psk2";
	if (!strcmp(enc, "wpa2-psk") || !strcmp(enc, "psk2"))
		return "psk2";
	if (!strcmp(enc, "wpa2-enterprise") || !strcmp(enc, "wpa2"))
		return "wpa2";
	if (!strcmp(enc, "wpa3-enterprise") || !strcmp(enc, "wpa3"))
		return "wpa3";
	if (!strcmp(enc, "wpa3-sae") || !strcmp(enc, "sae"))
		return "sae";
	if (!strcmp(enc, "open") || !strcmp(enc, "public") || !strcmp(enc, "none"))
		return "none";
	if (!strcmp(enc, "enhanced-open") || !strcmp(enc, "owe"))
		return "owe";
	return enc;
}

static bool enc_is_open(const char *enc)
{
	return enc && (!strcmp(enc, "open") || !strcmp(enc, "public") || !strcmp(enc, "none"));
}

static bool enc_is_owe(const char *enc)
{
	return enc && (!strcmp(enc, "enhanced-open") || strstr(enc, "owe") != NULL);
}

static bool enc_is_sae(const char *enc)
{
	return enc && strstr(enc, "sae") != NULL;
}

static bool enc_is_psk(const char *enc)
{
	return enc && (!strcmp(enc, "wpa2-psk") || !strcmp(enc, "psk2"));
}

static bool enc_is_wpa3(const char *enc)
{
	return enc && strstr(enc, "wpa3") != NULL;
}

static const char *pairwise_for_encryption(const char *encryption)
{
	/* WPA3 (enterprise, SAE) and OWE offer both CCMP and GCMP so clients
	 * can choose GCMP where supported; WPA2/WPA-PSK stay CCMP-only. Open
	 * networks have no pairwise cipher. */
	if (enc_is_open(encryption))
		return NULL;
	if (enc_is_wpa3(encryption) || enc_is_sae(encryption) || enc_is_owe(encryption))
		return "CCMP GCMP";
	if (strstr(encryption, "wpa2") || strstr(encryption, "psk") ||
	    strstr(encryption, "wpa"))
		return "CCMP";
	return NULL;
}

static int apply_profile(const char *ifaces, const char *ssid, const char *encryption,
			 const char *key, const char *country, bool enabled,
			 json_object *pf)
{
	if (!safe_ifaces(ifaces) || !safe_value(ssid) || !safe_value(encryption) || !safe_value(key))
		return -1;
	if (country && !safe_value(country))
		return -1;
	char copy[256];
	copy_str(copy, sizeof(copy), ifaces);
	char old_iface[32][64], old_ssid[32][256], old_enc[32][64], old_key[32][256], old_disabled[32][16], old_pairwise[32][32], old_owe_groups[32][16];
	char old_psk_file[32][160], old_sae_file[32][160], old_sae_track[32][16];
	bool old_psk_bak[32], old_sae_bak[32];
	bool controller_handshake = pf && json_get_bool_or(pf, "controller_handshake", false);
	bool ftm_responder = pf && json_get_bool_or(pf, "ftm_responder", false);
	const char *effective_key = key;
	if (controller_handshake && (enc_is_psk(encryption) || enc_is_sae(encryption)))
		effective_key = "";
	int count = 0;
	int requested = 0;
	for (char *tok = strtok(copy, ","); tok && count < 32; tok = strtok(NULL, ",")) {
		if (!safe_ifaces(tok)) return -1;
		requested++;
		/* A group binding (e.g. eap_radio1) applies to every AP in the
		 * group; skip ifaces this AP does not have instead of failing
		 * the whole profile with a uci "Invalid argument". */
		char probe[128];
		fmt_buf(probe, sizeof(probe), "uci -q show wireless.%s >/dev/null 2>&1", tok);
		if (system(probe) != 0) {
			fprintf(stderr, "profile iface %s not present on this AP; skipping\n", tok);
			continue;
		}
		copy_str(old_iface[count], sizeof(old_iface[count]), tok);
		old_ssid[count][0] = old_enc[count][0] = old_key[count][0] = old_disabled[count][0] = old_pairwise[count][0] = old_owe_groups[count][0] = 0;
		old_psk_file[count][0] = old_sae_file[count][0] = old_sae_track[count][0] = 0;
		old_psk_bak[count] = old_sae_bak[count] = false;
		uci_get(tok, "ssid", old_ssid[count], sizeof(old_ssid[count]));
		uci_get(tok, "encryption", old_enc[count], sizeof(old_enc[count]));
		uci_get(tok, "key", old_key[count], sizeof(old_key[count]));
		uci_get(tok, "disabled", old_disabled[count], sizeof(old_disabled[count]));
		uci_get(tok, "wpa_pairwise", old_pairwise[count], sizeof(old_pairwise[count]));
		uci_get(tok, "owe_groups", old_owe_groups[count], sizeof(old_owe_groups[count]));
		uci_get(tok, "wpa_psk_file", old_psk_file[count], sizeof(old_psk_file[count]));
		uci_get(tok, "sae_password_file", old_sae_file[count], sizeof(old_sae_file[count]));
		uci_get(tok, "sae_track_password", old_sae_track[count], sizeof(old_sae_track[count]));
		count++;
	}
	if (!count) {
		if (requested > 0) {
			/* The profile targets only ifaces this AP doesn't have —
			 * that's a valid group-binding outcome, not an error. */
			fprintf(stderr, "profile ifaces not present; skipping profile ssid=%s\n", ssid);
			return 0;
		}
		return -1;
	}
	const char *pairwise = pairwise_for_encryption(encryption);
	const char *uci_enc = uci_encryption_for(encryption);
	char cmd[1024];
	for (int i = 0; i < count; i++) {
		fmt_buf(cmd, sizeof(cmd),
			"uci set wireless.%s.ssid='%s' && uci set wireless.%s.encryption='%s' && "
			"uci set wireless.%s.key='%s' && uci set wireless.%s.disabled='%s'",
			old_iface[i], ssid, old_iface[i], uci_enc,
			old_iface[i], effective_key, old_iface[i], enabled ? "0" : "1");
		if (system(cmd) != 0)
			goto rollback;
		/* Managed BSSes advertise 802.11k RRM and 802.11v BSS transition
		 * support so clients expose their RM capabilities and neighbor /
		 * beacon reports work. */
		fmt_buf(cmd, sizeof(cmd),
			"uci set wireless.%s.ieee80211k='1' && "
			"uci set wireless.%s.bss_transition='1'",
			old_iface[i], old_iface[i]);
		if (system(cmd) != 0)
			goto rollback;
		if (ftm_responder) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.ftm_responder='1'", old_iface[i]);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.ftm_responder", old_iface[i]);
		}
		if (system(cmd) != 0)
			goto rollback;
		apply_profile_dtim(old_iface[i], pf);
		if (pairwise) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.wpa_pairwise='%s'",
				old_iface[i], pairwise);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.wpa_pairwise", old_iface[i]);
		}
		if (system(cmd) != 0)
			goto rollback;
		if (enc_is_owe(encryption)) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.owe_groups='19'", old_iface[i]);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.owe_groups", old_iface[i]);
		}
		if (system(cmd) != 0)
			goto rollback;
		json_object *pp_arr = NULL;
		bool have_pp = pf && json_object_object_get_ex(pf, "private_psks", &pp_arr) &&
			       pp_arr && json_object_get_type(pp_arr) == json_type_array;
		char psk_path[160], sae_path[160], psk_bak[200], sae_bak[200];
		snprintf(psk_path, sizeof(psk_path), "/etc/wavetail/psk-%.63s.conf", old_iface[i]);
		snprintf(sae_path, sizeof(sae_path), "/etc/wavetail/sae-%.63s.conf", old_iface[i]);
		snprintf(psk_bak, sizeof(psk_bak), "%s.rollback", psk_path);
		snprintf(sae_bak, sizeof(sae_bak), "%s.rollback", sae_path);
		unlink(psk_bak);
		unlink(sae_bak);
		old_psk_bak[i] = rename(psk_path, psk_bak) == 0;
		old_sae_bak[i] = rename(sae_path, sae_bak) == 0;
		bool have_psk_file = false, have_sae_file = false;
		if (have_pp && !controller_handshake && enc_is_psk(encryption)) {
			have_psk_file = write_private_psk_file(old_iface[i], "psk", pp_arr, false,
							       false, NULL, psk_path,
							       sizeof(psk_path));
		}
		if (have_pp && !controller_handshake && enc_is_sae(encryption)) {
			have_sae_file = write_private_psk_file(old_iface[i], "sae", pp_arr, true,
							       false, key, sae_path,
							       sizeof(sae_path));
		}
		if (!have_psk_file)
			unlink(psk_path);
		if (!have_sae_file)
			unlink(sae_path);
		fmt_buf(cmd, sizeof(cmd),
			"for opt in wpa_psk_file sae_password_file sae_track_password; do "
			"uci -q delete wireless.%s.$opt; done", old_iface[i]);
		if (system(cmd) != 0)
			goto rollback;
		if (have_psk_file) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.wpa_psk_file='%s'", old_iface[i], psk_path);
			if (system(cmd) != 0)
				goto rollback;
		}
		if (have_sae_file) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.sae_password_file='%s' && "
				"uci set wireless.%s.sae_track_password='64'",
				old_iface[i], sae_path, old_iface[i]);
			if (system(cmd) != 0)
				goto rollback;
		}
	}
	if (country && *country) {
		fmt_buf(cmd, sizeof(cmd), "uci set wireless.radio0.country='%s' && uci set wireless.radio1.country='%s' && iw reg set %s", country, country, country);
		if (system(cmd) != 0)
			goto rollback;
	}
	/* 802.11w (PMF): WPA3/sae requires it; WPA2 disables it for client
	 * compatibility (ieee80211w=0). The TK install policy follows: with
	 * 11w off the AP needs no IGTK; the data TK handling depends on
	 * tunnel_mode (see apply_tunnel_mode). */
	const char *pmf = (enc_is_sae(encryption) || enc_is_owe(encryption) ||
			    enc_is_wpa3(encryption)) ? "2" : "0";
	fmt_buf(cmd, sizeof(cmd), "uci set wireless.radio0.ieee80211w='%s' && uci set wireless.radio1.ieee80211w='%s'", pmf, pmf);
	if (system(cmd) != 0)
		goto rollback;
	if (run_command_async("uci commit wireless && ubus call network reload && ubus call network.wireless reconf", 60000) != 0)
		goto rollback;
	for (int i = 0; i < count; i++) {
		char bak[200];
		snprintf(bak, sizeof(bak), "/etc/wavetail/psk-%.63s.conf.rollback", old_iface[i]);
		unlink(bak);
		snprintf(bak, sizeof(bak), "/etc/wavetail/sae-%.63s.conf.rollback", old_iface[i]);
		unlink(bak);
	}
	policy_on_iface_reconf();
	fprintf(stderr, "profile applied to %s ssid=%s encryption=%s enabled=%d\n",
		ifaces, ssid, encryption, enabled);
	return 0;

rollback:
	fprintf(stderr, "profile apply failed; rolling back\n");
	for (int i = 0; i < count; i++) {
		fmt_buf(cmd, sizeof(cmd),
			"uci set wireless.%s.ssid='%s' && uci set wireless.%s.encryption='%s' && "
			"uci set wireless.%s.key='%s' && uci set wireless.%s.disabled='%s'",
			old_iface[i], old_ssid[i], old_iface[i], old_enc[i],
			old_iface[i], old_key[i], old_iface[i], old_disabled[i][0] ? old_disabled[i] : "1");
		(void)system(cmd);
		if (old_pairwise[i][0]) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.wpa_pairwise='%s'",
				old_iface[i], old_pairwise[i]);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.wpa_pairwise", old_iface[i]);
		}
		(void)system(cmd);
		if (old_owe_groups[i][0]) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.owe_groups='%s'",
				old_iface[i], old_owe_groups[i]);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.owe_groups", old_iface[i]);
		}
		(void)system(cmd);
		char psk_path[160], sae_path[160], psk_bak[200], sae_bak[200];
		snprintf(psk_path, sizeof(psk_path), "/etc/wavetail/psk-%.63s.conf", old_iface[i]);
		snprintf(sae_path, sizeof(sae_path), "/etc/wavetail/sae-%.63s.conf", old_iface[i]);
		snprintf(psk_bak, sizeof(psk_bak), "%s.rollback", psk_path);
		snprintf(sae_bak, sizeof(sae_bak), "%s.rollback", sae_path);
		if (old_psk_bak[i]) {
			if (rename(psk_bak, psk_path) != 0)
				unlink(psk_bak);
		} else {
			unlink(psk_path);
		}
		if (old_sae_bak[i]) {
			if (rename(sae_bak, sae_path) != 0)
				unlink(sae_bak);
		} else {
			unlink(sae_path);
		}
		fmt_buf(cmd, sizeof(cmd),
			"for opt in wpa_psk_file sae_password_file sae_track_password; do "
			"uci -q delete wireless.%s.$opt; done", old_iface[i]);
		(void)system(cmd);
		if (old_psk_file[i][0]) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.wpa_psk_file='%s'",
				old_iface[i], old_psk_file[i]);
			(void)system(cmd);
		}
		if (old_sae_file[i][0]) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.sae_password_file='%s'",
				old_iface[i], old_sae_file[i]);
			(void)system(cmd);
		}
		if (old_sae_track[i][0]) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.sae_track_password='%s'",
				old_iface[i], old_sae_track[i]);
			(void)system(cmd);
		}
	}
	(void)run_command_async("uci commit wireless && ubus call network reload && ubus call network.wireless reconf", 60000);
	policy_on_iface_reconf();
	return -1;
}

static int tunnel_setup_for_mode(const char *mode, bool teardown_first);

/// Set up or tear down tunnel interfaces based on tunnel_mode.
/// Modes: local-breakout (no tunnel), vxlan, gre-decrypted, gre-raw-crypted.
static int apply_tunnel_mode(const char *mode)
{
	if (strcmp(g_active_tunnel_mode, mode) != 0)
		g_active_tunnel_mode[0] = 0; /* force the path below to run */
	return tunnel_setup_for_mode(mode, true);
}

/// Idempotently re-assert the current mode's tunnel config WITHOUT a
/// teardown. tunnel-setup's *_matches() checks include bridge membership,
/// so this heals drift (e.g. netifd rebuilding a device unbridged at boot)
/// without disrupting a healthy tunnel.
static void reassert_tunnel_mode(void)
{
	if (!g_active_tunnel_mode[0])
		return;
	tunnel_setup_for_mode(g_active_tunnel_mode, false);
	// fw4's hardware flowtable caches UDP flows by (src,dst,port); if a
	// tunnel was rebuilt, stale entries keep forwarding into a dead path
	// (symptom: ICMP works, UDP tunnels silently dead). Flush so flows
	// re-learn through the new devices.
	(void)system("nft flush flowtable inet fw4 ft 2>/dev/null;"
		     "nft flush flowtable 2>/dev/null");
}

static int ifname_vlan(const char *ifname)
{
	if (!ifname || !*ifname)
		return -1;
	FILE *f = fopen("/etc/wavetail/bss.runtime", "r");
	if (!f)
		return -1;
	char line[512];
	int vlan = -1;
	while (fgets(line, sizeof(line), f)) {
		char name[64];
		int vid = -1;
		if (sscanf(line, "%63s %d", name, &vid) == 2 && !strcmp(name, ifname)) {
			vlan = vid;
			break;
		}
	}
	fclose(f);
	return vlan;
}

struct ubus_json_ctx {
	char *out;
	size_t outlen;
	bool ok;
};

static void ubus_json_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	(void)type;
	struct ubus_json_ctx *ctx = req ? req->priv : NULL;
	if (!ctx || !msg)
		return;
	char *json = blobmsg_format_json(msg, true);
	if (!json)
		return;
	if (json[0]) {
		int n = fmt_buf(ctx->out, ctx->outlen, "%.*s",
				(int)(ctx->outlen ? ctx->outlen - 1 : 0), json);
		if (n > 0 && (size_t)n < ctx->outlen)
			ctx->ok = true;
	}
	free(json);
}

static bool ubus_call_json(const char *iface, const char *method, const char *mac,
			   char *out, size_t outlen)
{
	unsigned int m[6];
	char extra[2], cmac[18];
	if (!g_ubus || !iface || !safe_ft_token(iface) || !method || !out || outlen < 8)
		return false;
	if (!mac || sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
			   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6 ||
	    m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
	    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
		return false;
	snprintf(cmac, sizeof(cmac), "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
	char obj[64];
	snprintf(obj, sizeof(obj), "hostapd.%s", iface);
	uint32_t id = 0;
	if (ubus_lookup_id(g_ubus, obj, &id) != 0)
		return false;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "addr", cmac);
	struct ubus_json_ctx ctx = { .out = out, .outlen = outlen, .ok = false };
	int ret = ubus_invoke(g_ubus, id, method, b.head, ubus_json_cb, &ctx, 50);
	blob_buf_free(&b);
	return ret == 0 && ctx.ok;
}

static bool pmksa_add_ubus(const char *iface, const char *mac, const char *pmk,
			   const char *pmkid, int akmp, int expires)
{
	if (!g_ubus || !iface || !safe_ft_token(iface) || !mac || !pmk || !pmkid)
		return false;
	char obj[64];
	snprintf(obj, sizeof(obj), "hostapd.%s", iface);
	uint32_t id = 0;
	if (ubus_lookup_id(g_ubus, obj, &id) != 0)
		return false;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "addr", mac);
	blobmsg_add_string(&b, "pmk", pmk);
	blobmsg_add_string(&b, "pmkid", pmkid);
	blobmsg_add_u32(&b, "akmp", (uint32_t)akmp);
	blobmsg_add_u32(&b, "expires", (uint32_t)expires);
	int ret = ubus_invoke(g_ubus, id, "wavetail_pmksa_add", b.head, NULL, NULL, 50);
	blob_buf_free(&b);
	return ret == 0;
}

/* On-demand PMKSA lookup from the controller key service. Called on probe,
 * auth and assoc so a roaming client gets the target-BSS PMKSA into hostapd
 * even when desired-state preprovisioning has not arrived yet. */
struct pmksa_req_ctx {
	char ifname[IFNAMSIZ];
	char cmac[18];
	uint64_t token;
};

static void fetch_pmksa_cb(void *vctx, bool ok, const char *status,
			   const char *body, size_t body_len)
{
	(void)status;
	struct pmksa_req_ctx *ctx = vctx;
	if (!ctx)
		return;
	int pending_idx = -1;
	for (int i = 0; i < g_ondemand_pending_n; i++) {
		if (!strcmp(g_ondemand_pending[i].iface, ctx->ifname) &&
		    !strcasecmp(g_ondemand_pending[i].mac, ctx->cmac) &&
		    g_ondemand_pending[i].token == ctx->token) {
			pending_idx = i;
			break;
		}
	}
	if (pending_idx < 0)
		return;
	g_ondemand_pending[pending_idx] =
		g_ondemand_pending[--g_ondemand_pending_n];
	if (!ok || !body || !body_len)
		return;
	wavetail_PmksaGetResponse msg = wavetail_PmksaGetResponse_init_zero;
	pb_istream_t stream = pb_istream_from_buffer((const pb_byte_t *)body, body_len);
	if (!pb_decode(&stream, wavetail_PmksaGetResponse_fields, &msg))
		return;
	if (!msg.ok || !msg.found || !msg.has_pmksa)
		return;
	const wavetail_PmksaInfo *pm = &msg.pmksa;
	char pmk[65], pmkid[33];
	if (pm->pmk.size != 32 || pm->pmkid.size != 16)
		return;
	if (hex_encode(pm->pmk.bytes, (int)pm->pmk.size, pmk, sizeof(pmk)) < 0 ||
	    hex_encode(pm->pmkid.bytes, (int)pm->pmkid.size, pmkid, sizeof(pmkid)) < 0)
		return;
	if (pm->iface[0] && strcmp(pm->iface, ctx->ifname))
		return;
	int akmp = (int)pm->akmp;
	int expires = (int)pm->expires_s;
	if (expires <= 0 || expires > 86400)
		expires = 43200;
	if (akmp <= 0)
		akmp = 1;
	if (pmksa_add_ubus(ctx->ifname, ctx->cmac, pmk, pmkid, akmp, expires)) {
		if (g_ondemand_pmksa_n < AP_MAX_STAS) {
			struct ondemand_pmksa *e = &g_ondemand_pmksa[g_ondemand_pmksa_n++];
			copy_str(e->iface, sizeof(e->iface), ctx->ifname);
			copy_str(e->mac, sizeof(e->mac), ctx->cmac);
			copy_str(e->pmkid, sizeof(e->pmkid), pmkid);
		}
	}
}

/* On-demand PMKSA lookup from the controller key service. Called on probe,
 * auth and assoc so a roaming client gets the target-BSS PMKSA into hostapd
 * even when desired-state preprovisioning has not arrived yet. */
static void fetch_pmksa_on_demand(const char *ifname, const char *mac)
{
	if (sounding_is_sta_mac(mac))
		return;
	if (!g_cfg.controller_count || !ifname_is_pmksa(ifname) || !mac)
		return;
	unsigned int m[6];
	char extra[2], cmac[18];
	if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
		   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6 ||
	    m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
	    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
		return;
	snprintf(cmac, sizeof(cmac), "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
	for (int j = 0; j < g_ondemand_pmksa_n; j++) {
		if (!strcmp(g_ondemand_pmksa[j].iface, ifname) &&
		    !strcasecmp(g_ondemand_pmksa[j].mac, cmac))
			return;
	}
	for (int j = 0; j < g_ondemand_pending_n; j++) {
		if (!strcmp(g_ondemand_pending[j].iface, ifname) &&
		    !strcasecmp(g_ondemand_pending[j].mac, cmac))
			return;
	}
	if (g_ondemand_pmksa_n + g_ondemand_pending_n >= AP_MAX_STAS)
		return;
	wavetail_PmksaGetRequest msg = wavetail_PmksaGetRequest_init_zero;
	copy_str(msg.mac, sizeof(msg.mac), cmac);
	copy_str(msg.iface, sizeof(msg.iface), ifname);
	struct pmksa_req_ctx *ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return;
	copy_str(ctx->ifname, sizeof(ctx->ifname), ifname);
	copy_str(ctx->cmac, sizeof(ctx->cmac), cmac);
	ctx->token = ++g_ondemand_token;
	if (!ctx->token)
		ctx->token = ++g_ondemand_token;
	if (g_ondemand_pending_n >= AP_MAX_STAS) {
		free(ctx);
		return;
	}
	struct ondemand_pending *pe =
		&g_ondemand_pending[g_ondemand_pending_n++];
	copy_str(pe->iface, sizeof(pe->iface), ifname);
	copy_str(pe->mac, sizeof(pe->mac), cmac);
	pe->token = ctx->token;
	if (!agent_bus_request_pb("POST", "/v1/agent/pmksa/get", &msg,
				  wavetail_PmksaGetRequest_fields,
				  fetch_pmksa_cb, ctx)) {
		/* bus took ownership of ctx; remove pending marker */
		for (int j = 0; j < g_ondemand_pending_n; j++) {
			if (g_ondemand_pending[j].token == pe->token) {
				g_ondemand_pending[j] =
					g_ondemand_pending[--g_ondemand_pending_n];
				break;
			}
		}
	}
}

static void ondemand_pmksa_forget(const char *iface, const char *mac)
{
	if (!iface || !mac)
		return;
	for (int j = 0; j < g_ondemand_pmksa_n; ) {
		if (!strcmp(g_ondemand_pmksa[j].iface, iface) &&
		    !strcasecmp(g_ondemand_pmksa[j].mac, mac)) {
			g_ondemand_pmksa[j] = g_ondemand_pmksa[--g_ondemand_pmksa_n];
			continue;
		}
		j++;
	}
	for (int j = 0; j < g_ondemand_pending_n; ) {
		if (!strcmp(g_ondemand_pending[j].iface, iface) &&
		    !strcasecmp(g_ondemand_pending[j].mac, mac)) {
			g_ondemand_pending[j] =
				g_ondemand_pending[--g_ondemand_pending_n];
			continue;
		}
		j++;
	}
}

static bool query_sta_key(const char *iface, const char *mac, char *tk, size_t tklen,
			  char *suite, size_t suitelen, char *aa, size_t aalen)
{
	char buf[1024];
	if (!tk || tklen < 33 || !suite || suitelen < 8 || !aa || aalen < 18)
		return false;
	if (!ubus_call_json(iface, "wavetail_sta_key", mac, buf, sizeof(buf)))
		return false;
	json_object *root = json_tokener_parse(buf);
	if (!root)
		return false;
	const char *t = json_get_string(root, "tk");
	const char *s = json_get_string(root, "suite");
	const char *a = json_get_string(root, "aa");
	bool ok = t && strlen(t) == 32 && s && a && strlen(a) == 17;
	if (ok) {
		for (const char *p = t; *p; p++)
			if (!isxdigit((unsigned char)*p)) ok = false;
		if (strcmp(s, "ccmp") && strcmp(s, "gcmp"))
			ok = false;
		for (const char *p = a; *p; p++)
			if (!isxdigit((unsigned char)*p) && *p != ':') ok = false;
	}
	if (ok) {
		copy_str(tk, tklen, t);
		copy_str(suite, suitelen, s);
		copy_str(aa, aalen, a);
	}
	json_object_put(root);
	return ok;
}

static void post_keyed_tk(const char *ifname, const char *mac, const char *tk,
			  const char *suite, const char *aa, bool ft)
{
	if (!ifname || !safe_ft_token(ifname) || !mac || !tk || !suite || !aa)
		return;
	wavetail_TkReport msg = wavetail_TkReport_init_zero;
	copy_str(msg.mac, sizeof(msg.mac), mac);
	copy_str(msg.iface, sizeof(msg.iface), ifname);
	copy_str(msg.suite, sizeof(msg.suite), suite);
	copy_str(msg.aa, sizeof(msg.aa), aa);
	msg.ft = ft;
	int tlen = hex_to_bytes(tk, msg.tk.bytes, sizeof(msg.tk.bytes));
	if (tlen < 0)
		return;
	msg.tk.size = (pb_size_t)tlen;
	/* Active/active HA: both controllers keep the client's verified TK. */
	for (int i = 0; i < g_cfg.controller_count; i++) {
		if (!agent_bus_request_pb_to(i, "POST", "/v1/agent/tk", &msg,
					     wavetail_TkReport_fields, NULL, NULL))
			fprintf(stderr, "keyed tk bus enqueue failed for %s on %s\n", mac, ifname);
	}
}

static bool sta_key_info(const char *iface, const char *mac, bool *ft, unsigned *akm,
			 char *psk_name, size_t psk_name_len)
{
	char buf[512];
	if (ft)
		*ft = false;
	if (akm)
		*akm = 0;
	if (psk_name && psk_name_len)
		psk_name[0] = 0;
	if (!ubus_call_json(iface, "wavetail_sta_info", mac, buf, sizeof(buf)))
		return false;
	json_object *root = json_tokener_parse(buf);
	if (!root)
		return false;
	json_object *o = NULL;
	if (ft && json_object_object_get_ex(root, "ft", &o) && o)
		*ft = json_object_get_boolean(o) != 0;
	if (akm && json_object_object_get_ex(root, "akm", &o) && o)
		*akm = (unsigned)json_object_get_int64(o);
	if (psk_name && psk_name_len &&
	    json_object_object_get_ex(root, "psk_name", &o) && o) {
		const char *name = json_object_get_string(o);
		if (name && safe_ft_token(name))
			copy_str(psk_name, psk_name_len, name);
	}
	json_object_put(root);
	return true;
}

static bool sta_uses_ft(const char *iface, const char *mac)
{
	bool ft = false;
	(void)sta_key_info(iface, mac, &ft, NULL, NULL, 0);
	return ft;
}

static void report_sta_pmk(const char *iface, const char *mac)
{
	char buf[1024];
	if (!iface || !safe_ft_token(iface) || !mac)
		return;
	if (!ubus_call_json(iface, "wavetail_sta_pmk", mac, buf, sizeof(buf)))
		return;
	json_object *root = json_tokener_parse(buf);
	if (!root)
		return;
	const char *pmk = json_get_string(root, "pmk");
	bool ok = pmk && strlen(pmk) == 64;
	if (ok)
		for (const char *p = pmk; *p; p++)
			if (!isxdigit((unsigned char)*p)) ok = false;
	if (ok) {
		wavetail_XxkeyReport msg = wavetail_XxkeyReport_init_zero;
		copy_str(msg.mac, sizeof(msg.mac), mac);
		copy_str(msg.iface, sizeof(msg.iface), iface);
		int klen = hex_to_bytes(pmk, msg.xxkey.bytes, sizeof(msg.xxkey.bytes));
		if (klen == 32) {
			msg.xxkey.size = (pb_size_t)klen;
			agent_bus_request_pb("POST", "/v1/agent/xxkey", &msg,
					     wavetail_XxkeyReport_fields, NULL, NULL);
		}
	}
	json_object_put(root);
}

static void post_disconnect(const char *ifname, const char *mac, unsigned reason)
{
	if (sounding_is_sta_mac(mac))
		return;
	unsigned int m[6];
	char extra[2];
	if (!ifname || !safe_ft_token(ifname) || !mac || !*mac)
		return;
	if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
		   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6)
		return;
	if (m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
	    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
		return;
	char cmac[18];
	snprintf(cmac, sizeof(cmac), "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
	seen_client_forget(ifname, cmac);
	assoc_retry_forget(ifname, cmac);
	(void)take_pending_assoc(ifname, cmac);
	wavetail_DisconnectReport msg = wavetail_DisconnectReport_init_zero;
	copy_str(msg.mac, sizeof(msg.mac), cmac);
	copy_str(msg.iface, sizeof(msg.iface), ifname);
	msg.reason = reason;
	/* Both controllers need the disconnect so active/active owner state and
	 * cached PTKSA/M1 are consistent; 802.11-2020 4.10.3.5 and 11.3.4.4-5
	 * delete the PTKSA on disassociation/deauthentication. */
	for (int i = 0; i < g_cfg.controller_count; i++)
		agent_bus_request_pb_to(i, "POST", "/v1/agent/disconnect", &msg,
					wavetail_DisconnectReport_fields, NULL, NULL);
}

static void post_assoc(const char *ifname, const char *mac, bool authorized,
		       bool force, bool new_assoc, bool ft, unsigned akm, uint64_t event_ms)
{
	if (!ifname || !mac || !*mac)
		return;
	if (sounding_is_sta_mac(mac))
		return;
	/* Copy caller strings: ubus callbacks may pass pointers into a libubus
	 * message buffer, which nested ubus_invoke() calls in sta_key_info()
	 * can reuse before we finish building the association event. */
	char ifname_buf[IFNAMSIZ];
	char mac_buf[18];
	if (strlen(ifname) >= sizeof(ifname_buf) || strlen(mac) >= sizeof(mac_buf))
		return;
	copy_str(ifname_buf, sizeof(ifname_buf), ifname);
	copy_str(mac_buf, sizeof(mac_buf), mac);
	ifname = ifname_buf;
	mac = mac_buf;
	uint64_t assoc_ms = new_assoc ? event_ms : 0;
	uint64_t authorized_ms = authorized && !new_assoc ? event_ms : 0;
	seen_client_add(ifname, mac);
	/* Already authorized: drop any queued delayed new_assoc control
	 * action, retaining its original timestamp for diagnostics. */
	if (authorized && !new_assoc)
		assoc_ms = take_pending_assoc(ifname, mac);
	/* Short dedup window: the poll runs every 30s, so unauthenticated
	 * clients (controller-handshake BSS: retry EAP/M1) are reported on each
	 * poll; already-authorized clients are flagged so the controller
	 * keeps the live PTK instead of rekeying. */
	static struct { char mac[18]; time_t last; } seen[MAX_CLIENTS];
	static int seen_n;
	time_t now = time(NULL);
	bool skip = false;
	bool seen_before = false;
	for (int i = 0; i < seen_n; i++) {
		if (!strcasecmp(seen[i].mac, mac)) {
			seen_before = true;
			if (!force && now - seen[i].last < 20) {
				skip = true;
			} else {
				seen[i].last = now;
			}
			break;
		}
	}
	if (skip && !assoc_ms)
		return;
	if (!seen_before && seen_n < (int)(sizeof(seen) / sizeof(seen[0]))) {
		copy_str(seen[seen_n].mac, sizeof(seen[seen_n].mac), mac);
		seen[seen_n].last = now;
		seen_n++;
	}
	int vlan = ifname_vlan(ifname);
	if (vlan < 0)
		return;
	const char *band = !strncmp(ifname, "w6", 2) ? "6g"
			: !strncmp(ifname, "w5", 2) ? "5g" : "2g";
	wavetail_ClientAssocReport msg = wavetail_ClientAssocReport_init_zero;
	copy_str(msg.mac, sizeof(msg.mac), mac);
	msg.vlan = vlan;
	copy_str(msg.band, sizeof(msg.band), band);
	copy_str(msg.iface, sizeof(msg.iface), ifname);
	msg.authorized = authorized;
	msg.new_assoc = new_assoc;
	if (new_assoc && ifname_is_keyed(ifname)) {
		msg.ft = ft;
		if (akm)
			msg.akm = akm;
	}
	char psk_name[32] = "";
	bool info_ft = false;
	unsigned info_akm = 0;
	(void)sta_key_info(ifname, mac, &info_ft, &info_akm, psk_name, sizeof(psk_name));
	if (psk_name[0])
		copy_str(msg.psk_name, sizeof(msg.psk_name), psk_name);
	if (new_assoc) {
		msg.ft = ft || info_ft;
		unsigned a = akm ? akm : info_akm;
		if (a)
			msg.akm = a;
	} else if (info_ft) {
		msg.ft = true;
		if (info_akm)
			msg.akm = info_akm;
	}
	if (assoc_ms) {
		msg.assoc_mono_ms = assoc_ms;
		msg.sent_mono_ms = now_ms();
		if (g_boot_id[0])
			copy_str(msg.boot_id, sizeof(msg.boot_id), g_boot_id);
	}
	if (authorized_ms)
		msg.authorized_mono_ms = authorized_ms;
	/* Both controllers see the association so the active/active owner
	 * generates the M1 matching the L2-hashed raw M2 path. */
	for (int i = 0; i < g_cfg.controller_count; i++)
		agent_bus_request_pb_to(i, "POST", "/v1/agent/client",
					&msg, wavetail_ClientAssocReport_fields,
					client_bus_cb_pb, NULL);
}

static void post_bfd_state(const char *ip, bool up)
{
	wavetail_BfdReport msg = wavetail_BfdReport_init_zero;
	copy_str(msg.peer, sizeof(msg.peer), ip);
	msg.up = up;
	for (int i = 0; i < g_cfg.controller_count; i++)
		agent_bus_request_pb_to(i, "POST", "/v1/agent/bfd", &msg,
					wavetail_BfdReport_fields, NULL, NULL);
}

/// Extract the controller host from a configured controller URL
/// (https://[v6]:port/... or https://host:port/...).
static void controller_host_from_url(const char *url, char *out, size_t outlen)
{
	out[0] = 0;
	if (!url) return;
	const char *h = strstr(url, "://");
	h = h ? h + 3 : url;
	if (h[0] == '[') {
		const char *end = strchr(h, ']');
		if (!end) return;
		size_t n = (size_t)(end - (h + 1));
		if (n >= outlen) n = outlen - 1;
		memcpy(out, h + 1, n);
		out[n] = 0;
		return;
	}
	size_t n = strcspn(h, ":/");
	if (n >= outlen) n = outlen - 1;
	memcpy(out, h, n);
	out[n] = 0;
}

/* The agent owns /etc/wavetail/telemetry.conf: its endpoints are the
 * assigned controllers, derived from the provisioned controller URLs. The
 * collector fixes the port (4318) and the /v1/metrics, /v1/logs paths
 * itself, so only bare hosts are written. The file is rewritten (and the
 * collector restarted) only when the endpoint set actually differs, so an
 * unchanged boot neither rewrites nor restarts anything. */
static void endpoint_host(const char *entry, char *out, size_t outlen)
{
	if (strstr(entry, "://")) {
		controller_host_from_url(entry, out, outlen);
		return;
	}
	copy_str(out, outlen, entry);
}

/* Trim whitespace and strip surrounding quotes/commas from a config value. */
static char *clean_entry(char *s)
{
	while (*s == ' ' || *s == '\t' || *s == '"' || *s == ',')
		s++;
	size_t n = strlen(s);
	while (n && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == '"' ||
	             s[n - 1] == ',' || s[n - 1] == ' ' || s[n - 1] == '\t'))
		s[--n] = 0;
	return s;
}

static void sync_telemetry_conf(void)
{
	static const char path[] = "/etc/wavetail/telemetry.conf";
	char want[8][256];
	int nwant = 0;
	for (int i = 0; i < g_cfg.controller_count && nwant < 8; i++) {
		char host[256];
		controller_host_from_url(g_cfg.controllers[i], host, sizeof(host));
		if (!host[0])
			continue;
		bool dup = false;
		for (int j = 0; j < nwant; j++)
			if (!strcmp(want[j], host)) dup = true;
		if (!dup)
			copy_str(want[nwant++], sizeof(want[0]), host);
	}
	/* Unconfigured agent: leave the file alone rather than blank it. */
	if (nwant == 0)
		return;

	FILE *in = fopen(path, "r");
	char rest[64][512];
	int nrest = 0;
	char have[8][256];
	int nhave = 0;
	if (in) {
		char line[512];
		bool in_array = false;
		while (fgets(line, sizeof(line), in)) {
			char *s = line;
			while (*s == ' ' || *s == '\t') s++;
			if (*s == '#' || *s == '\n' || *s == '\r' || !*s)
				continue; /* comments and blanks are regenerated */
			char *eq = strchr(s, '=');
			if (!in_array && eq) {
				char key[64];
				size_t kn = (size_t)(eq - s);
				if (kn >= sizeof(key)) kn = sizeof(key) - 1;
				memcpy(key, s, kn);
				key[kn] = 0;
				char *ke = key + kn;
				while (ke > key && (ke[-1] == ' ' || ke[-1] == '\t')) *--ke = 0;
				bool key_is_endpoint = !strcmp(key, "endpoints") || !strcmp(key, "endpoint");
				if (!key_is_endpoint) {
					/* setting line: pass through untouched */
					if (nrest < 64)
						copy_str(rest[nrest++], sizeof(rest[0]), s);
					continue;
				}
				const char *v = eq + 1;
				while (*v == ' ' || *v == '\t') v++;
				if (*v == '[') {
					const char *close = strchr(v, ']');
					/* inline entries: endpoints = ["a", "b"] */
					char buf[512];
					copy_str(buf, sizeof(buf), close ? v : v + 1);
					if (close) {
						char *b = strchr(buf, ']');
						if (b) *b = 0;
					}
					for (char *tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
						char *ent = clean_entry(tok);
						if (*ent) {
							endpoint_host(ent, have[nhave < 8 ? nhave : 7],
							              sizeof(have[0]));
							if (nhave < 8) nhave++;
						}
					}
					in_array = !close;
				} else {
					char *ent = clean_entry(eq + 1);
					if (*ent) {
						endpoint_host(ent, have[nhave < 8 ? nhave : 7],
						              sizeof(have[0]));
						if (nhave < 8) nhave++;
					}
				}
				continue;
			} else if (in_array) {
				/* the array's closing bracket line cleans to empty */
				if (strcspn(s, "]") == 0) {
					in_array = false;
					continue;
				}
				char *ent = clean_entry(s);
				if (!*ent) {
					in_array = false;
					continue;
				}
				endpoint_host(ent, have[nhave < 8 ? nhave : 7], sizeof(have[0]));
				if (nhave < 8) nhave++;
				continue;
			}
			/* pass through real settings only; stray entry/bracket lines
			 * from a mangled file are dropped */
			if (!eq)
				continue;
			if (nrest < 64)
				copy_str(rest[nrest++], sizeof(rest[0]), s);
		}
		fclose(in);
	}

	/* Compare as sorted sets: order in the config is not semantic. */
	for (int i = 0; i < nwant; i++)
		for (int j = i + 1; j < nwant; j++)
			if (strcmp(want[i], want[j]) > 0) {
				char tmp[256];
				copy_str(tmp, sizeof(tmp), want[i]);
				copy_str(want[i], sizeof(want[i]), want[j]);
				copy_str(want[j], sizeof(want[j]), tmp);
			}
	bool same = nwant == nhave;
	if (same) {
		for (int i = 0; i < nwant; i++)
			if (strcmp(want[i], have[i])) same = false;
	}
	if (same)
		return;

	char tmp[300];
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	FILE *out = fopen(tmp, "w");
	if (!out)
		return;
	fprintf(out,
		"# wavetail-telemetry configuration (TOML)\n"
		"# Endpoints are managed by wavetail-agent (the assigned controllers);\n"
		"# the port (4318) and /v1/metrics, /v1/logs paths are fixed in the\n"
		"# collector. Persistent mTLS.\n"
		"endpoints = [\n");
	for (int i = 0; i < nwant; i++)
		fprintf(out, "  \"%s\",\n", want[i]);
	fprintf(out, "]\n");
	for (int i = 0; i < nrest; i++)
		fputs(rest[i], out);
	fclose(out);
	if (rename(tmp, path) < 0) {
		unlink(tmp);
		return;
	}
	fprintf(stderr, "telemetry endpoints updated:");
	for (int i = 0; i < nwant; i++)
		fprintf(stderr, " %s", want[i]);
	fprintf(stderr, "\n");
	if (!access("/etc/init.d/wavetail-telemetry", X_OK))
		system("/etc/init.d/wavetail-telemetry restart >/dev/null 2>&1 &");
}

/* Persist the active tunnel mode for load_runtime_state() on restart. */
static void save_tunnel_mode(void)
{
	FILE *f = fopen("/etc/wavetail/tunnel.mode", "w");
	if (!f)
		return;
	fprintf(f, "%s\n", g_active_tunnel_mode);
	fclose(f);
}

/// Build the controller IP list and run tunnel-setup for the mode.
/// teardown_first: only on a real mode change (destroys existing tunnels).
static int tunnel_setup_for_mode(const char *mode, bool teardown_first)
{
	char cmd[512];
	mode = canonical_tunnel_mode(mode);

	// Determine controller IPs from agent config. URLs look like
	// "https://controller.example:7444" or "https://[<ipv6-address>]:7444" —
	// strip scheme, brackets and port. DNS names are fine too.
	static char ip1[128], ip2[128];
	controller_host_from_url(g_cfg.controllers[0], ip1, sizeof(ip1));
	controller_host_from_url(g_cfg.controllers[1], ip2, sizeof(ip2));
	if (strcmp(g_protection, "none")) {
		/* The legacy direct tunnel commands do not implement protection. */
		if (strcmp(mode, "multi") && strcmp(mode, "local-breakout"))
			return -1;
		if (!g_transport_ip[0][0]) return -1;
		copy_str(ip1, sizeof(ip1), g_transport_ip[0]);
		copy_str(ip2, sizeof(ip2), g_transport_ip[1]);
	}

	// Teardown only on a real mode change (destroys any existing tunnels);
	// a periodic re-assert must be non-destructive.
	if (teardown_first && system("/usr/sbin/tunnel-setup teardown") != 0)
		return -1;

	if (strcmp(mode, "multi") == 0) {
		if (strspn(ip1, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.:-_") != strlen(ip1) ||
		    strspn(ip2, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.:-_") != strlen(ip2))
			return -1;
		fmt_buf(cmd, sizeof(cmd), "/usr/sbin/tunnel-setup multi '%s' '%s' %s", ip1, ip2, g_protection);
		if (system(cmd) != 0) return -1;
	} else if (strcmp(mode, "local-breakout") == 0) {
		fmt_buf(cmd, sizeof(cmd), "/usr/sbin/tunnel-setup local-breakout");
		if (system(cmd) != 0) return -1;
	} else if (strcmp(mode, "vxlan") == 0) {
		fmt_buf(cmd, sizeof(cmd), "/usr/sbin/tunnel-setup vxlan 100 %s %s", ip1, ip2);
		if (system(cmd) != 0) return -1;
	} else if (strcmp(mode, "gre-decrypted") == 0) {
		fmt_buf(cmd, sizeof(cmd), "/usr/sbin/tunnel-setup gre-decrypted %s %s", ip1, ip2);
		if (system(cmd) != 0) return -1;
	} else if (strcmp(mode, "gre-raw-crypted") == 0) {
		fmt_buf(cmd, sizeof(cmd), "/usr/sbin/tunnel-setup gre-raw-crypted %s %s", ip1, ip2);
		if (system(cmd) != 0) return -1;
	}

	if (mode != g_active_tunnel_mode) {
		copy_str(g_active_tunnel_mode, sizeof(g_active_tunnel_mode), mode);
		save_tunnel_mode();
	}
	g_tunnel_ready = true;
	// Re-apply BFD/uplink health to the l2tun peer active bits after every
	// tunnel reconcile: a config rewrite resets the peers to their script
	// defaults, while the BFD session state only rewrites on transitions.
	pthread_mutex_lock(&g_bfd_lock);
	bfd_force_rebalance();
	pthread_mutex_unlock(&g_bfd_lock);
	if (teardown_first) {
		fprintf(stderr, "tunnel mode set to %s\n", mode);
		// BSS/tunnel devices now exist: refresh fw4's flowtable device list,
		// then flush cached flows so traffic re-learns through the new devices.
		(void)system("/etc/init.d/firewall reload 2>/dev/null; "
			     "nft flush flowtable inet fw4 ft 2>/dev/null; "
			     "nft flush flowtable 2>/dev/null");
	}
	return 0;
}

static bool transport_peer_matches(const char *url, const char *ip)
{
	char host[128], port[16] = "7444";
	struct addrinfo hints = {0}, *res = NULL;
	unsigned char addr[16];
	controller_host_from_url(url, host, sizeof(host));
	if (!host[0]) return false;
	if (inet_pton(AF_INET, host, addr) == 1)
		return inet_pton(AF_INET, ip, addr) == 1;
	if (inet_pton(AF_INET6, host, addr) == 1)
		return inet_pton(AF_INET6, ip, addr) == 1;
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, port, &hints, &res) != 0 || !res)
		return false;
	bool match = false;
	for (struct addrinfo *ai = res; ai && !match; ai = ai->ai_next) {
		if (ai->ai_family == AF_INET)
			match = inet_pton(AF_INET, ip, addr) == 1 &&
				!memcmp(addr, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, 4);
		else if (ai->ai_family == AF_INET6)
			match = inet_pton(AF_INET6, ip, addr) == 1 &&
				!memcmp(addr, &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr, 16);
	}
	freeaddrinfo(res);
	return match;
}

static struct {
	char ip[INET6_ADDRSTRLEN], key[65];
} transport_cache[2];

/* Exchange secrets only on the controller's authenticated agent connection.
 * The controller never sees our WG private key. Pass credentials to the
 * helper on an unlinked descriptor, outside argv, logs and desired state. */
static int transport_exchange(bool wg, char addresses[2][INET6_ADDRSTRLEN])
{
	wavetail_TransportRequest req = wavetail_TransportRequest_init_zero;
	copy_str(req.mode, sizeof(req.mode), wg ? "wireguard" : "ipsec");
	if (wg) {
		char key[64] = "";
		FILE *pub = popen("/usr/sbin/tunnel-setup wg-pubkey", "r");
		if (!pub) return -1;
		bool ok = fgets(key, sizeof(key), pub) != NULL;
		key[strcspn(key, "\r\n")] = 0;
		if (pclose(pub) || !ok || strlen(key) != 44) return -1;
		copy_str(req.public_key, sizeof(req.public_key), key);
	}
	char path[] = "/var/run/wavetail-peer.XXXXXX";
	int fd = mkostemp(path, O_CLOEXEC);
	if (fd < 0) return -1;
	if (unlink(path)) { close(fd); return -1; }
	int n = 0, rc = -1;
	for (int i = 0; i < g_cfg.controller_count && n < 2; i++) {
		wavetail_TransportResponse resp = wavetail_TransportResponse_init_zero;
		bool ok = bus_sync_request(i, "POST", "/v1/agent/transport",
					   &req, wavetail_TransportRequest_fields,
					   &resp, wavetail_TransportResponse_fields);
		if (ok) {
			const char *ip = resp.endpoint;
			const char *key = wg ? resp.public_key : resp.id;
			if (!wg && (!*key || strlen(key) > 63))
				ok = false;
			else if (!transport_peer_valid(ip, key, wg) ||
				 !transport_peer_matches(g_cfg.controllers[i], ip))
				ok = false;
			if (ok) {
				copy_str(transport_cache[i].ip, INET6_ADDRSTRLEN, ip);
				copy_str(transport_cache[i].key, sizeof(transport_cache[i].key), key);
			}
		}
		/* Preserve established peer slots across a missed poll. */
		if (!transport_cache[i].ip[0]) continue;
		if (i && (!strcmp(transport_cache[i].ip, transport_cache[0].ip) ||
			  (wg && !strcmp(transport_cache[i].key, transport_cache[0].key))))
			goto out;
		if (dprintf(fd, "%s %s\n", transport_cache[i].ip, transport_cache[i].key) < 0)
			goto out;
		copy_str(addresses[n++], INET6_ADDRSTRLEN, transport_cache[i].ip);
	}
	if (!n || lseek(fd, 0, SEEK_SET) < 0) goto out;
	pid_t child = fork();
	if (!child) {
		if (dup2(fd, STDIN_FILENO) < 0) _exit(126);
		execl("/usr/sbin/tunnel-setup", "tunnel-setup",
		      wg ? "wireguard-config" : "ipsec-config", (char *)NULL);
		_exit(127);
	}
	if (child > 0) {
		int status = wait_child_async(child, 30000);
		if (status >= 0) rc = status;
	}
out:
	close(fd);
	return rc;
}

/* Persist the applied protection mode and peer endpoints for restart. */
static void save_transport_state(void)
{
	FILE *f = fopen("/etc/wavetail/transport.state", "w");
	if (!f)
		return;
	fprintf(f, "%s\n%s\n%s\n", g_protection,
		g_transport_ip[0], g_transport_ip[1]);
	fclose(f);
}

/* Restore the last applied tunnel mode and transport state so an agent
 * restart does not tear down healthy tunnels; the desired-state hash and
 * profile_runtime_matches() decide whether a wireless apply is needed. */
static void load_runtime_state(void)
{
	char buf[128];
	FILE *f = fopen("/etc/wavetail/tunnel.mode", "r");
	if (f) {
		if (fgets(buf, sizeof(buf), f)) {
			char *t = trim(buf);
			if (t[0] && safe_value(t))
				copy_str(g_active_tunnel_mode,
					 sizeof(g_active_tunnel_mode), t);
		}
		fclose(f);
	}
	f = fopen("/etc/wavetail/transport.state", "r");
	if (f) {
		char prot[16] = "", p0[INET6_ADDRSTRLEN] = "", p1[INET6_ADDRSTRLEN] = "";
		if (fgets(prot, sizeof(prot), f) &&
		    fgets(p0, sizeof(p0), f) &&
		    fgets(p1, sizeof(p1), f)) {
			char *tp = trim(prot);
			char *t0 = trim(p0);
			char *t1 = trim(p1);
			if (!strcmp(tp, "none") || !strcmp(tp, "ipsec") ||
			    !strcmp(tp, "wireguard")) {
				copy_str(g_protection_store,
					 sizeof(g_protection_store), tp);
				g_protection = g_protection_store;
				copy_str(g_transport_ip[0],
					 sizeof(g_transport_ip[0]), t0);
				copy_str(g_transport_ip[1],
					 sizeof(g_transport_ip[1]), t1);
				g_transport_configured = true;
			}
		}
		fclose(f);
	}
}

static int apply_transport(json_object *root)
{
	json_object *a = NULL, *b = NULL;
	if (!json_object_object_get_ex(root, "ap_ipsec", &a) || !json_object_is_type(a, json_type_boolean))
		return -1;
	bool ipsec = json_object_get_boolean(a);
	bool have_wg = json_object_object_get_ex(root, "ap_wireguard", &b) &&
		       json_object_is_type(b, json_type_boolean);
	if (!have_wg && (ipsec || !strcmp(g_protection, "wireguard")))
		return -1;
	bool wg = have_wg && json_object_get_boolean(b);
	const char *next = wg ? "wireguard" : ipsec ? "ipsec" : "none";
	bool change = !g_transport_configured || strcmp(next, g_protection);
	if (change || (wg && ipsec)) {
		OPENSSL_cleanse(transport_cache, sizeof(transport_cache));
		g_transport_configured = false;
		g_tunnel_ready = false;
		g_profile_checked = false;
		g_active_tunnel_mode[0] = 0;
		if (system("/usr/sbin/tunnel-setup teardown") || (wg && ipsec))
			return -1;
		if (system("/usr/sbin/tunnel-setup transport-off"))
			return -1;
	}
	char peers[2][INET6_ADDRSTRLEN] = {{0}};
	if ((wg || ipsec) && transport_exchange(wg, peers))
		return -1;
	if (memcmp(g_transport_ip, peers, sizeof(peers)))
		g_profile_checked = false;
	memcpy(g_transport_ip, peers, sizeof(peers));
	copy_str(g_protection_store, sizeof(g_protection_store), next);
	g_protection = g_protection_store;
	g_transport_configured = true;
	save_transport_state();
	if (change) fprintf(stderr, "tunnel protection: %s\n", next);
	return 0;
}

/// Apply one generic UCI setting from desired state ("section.option"=value).
/// The controller relays hardware-agnostic settings; the AP applies what it
/// knows (unknown sections/options simply no-op via uci -q).
/// Apply the minimum-rate policy to all radios of a band. Rates in the uci
/// lists are in units of 0.1 Mbps (60 = 6 Mbps). Sets:
///   legacy_rates=0 (kills DSSS/CCK), basic_rate=[floor], supported_rates=[floor..54]
/// A floor of 0 leaves the radio untouched.
/// Apply the underlay MTU via uci — netifd owns the interfaces and will
/// revert raw `ip link set` on the next reload.
/// Worst-case tunnel overhead: client 1500 + VLAN tag 4 + VXLAN over IPv6
/// outer 70 + ESP ~38 → underlay ≥ 1612. Client-facing devices (br100,
/// tunnels) carry plain 1500.
static void apply_mtu(int mtu)
{
	char cmd[2048];
	if (mtu < 1500 || mtu > 9000)
		return;
	/* netifd owns interfaces: the underlay bridge (br-lan) gets the
	 * tunnel-overhead headroom; br100 (client side) stays 1500. The
	 * bridge MTU does not propagate to its port eth0, and the mt7981 GMAC
	 * caps at 2030, so clamp the eth0 device MTU to the port's maxmtu.
	 * A reload tears down and recreates br-lan (including DHCP), so wait
	 * for IPv4 to come back before returning; otherwise the immediately
	 * following tunnel-setup fails with "cannot detect IP". Also verify
	 * the live MTU and re-assert it if netifd left the old value. */
	fmt_buf(cmd, sizeof(cmd),
		"MAX=$(ip -d link show eth0 2>/dev/null | sed -n 's/.*maxmtu \\([0-9][0-9]*\\).*/\\1/p'); "
		"ETH=%d; [ -n \"$MAX\" ] && [ \"$ETH\" -gt \"$MAX\" ] && ETH=$MAX; "
		"BR=$(uci -q get 'network.@device[0].mtu' 2>/dev/null); "
		"EC=$(uci -q get network.eth0.mtu 2>/dev/null); "
		"if [ \"$BR\" != \"%d\" ] || [ \"$EC\" != \"$ETH\" ]; then "
		"  uci set 'network.@device[0].mtu=%d'; "
		"  uci set network.eth0=device; "
		"  uci set network.eth0.name=eth0; "
		"  uci set network.eth0.mtu=$ETH; "
		"  uci set network.br100.mtu=1500 2>/dev/null; "
		"  uci commit network; "
		"  /sbin/service network reload 2>/dev/null; "
		"  for i in 1 2 3 4 5 6 7 8 9 10; do "
		"    [ -r /sys/class/net/br-lan/mtu ] && ip -4 route show default 2>/dev/null | grep -q . && break; "
		"    sleep 1; "
		"  done; "
		"fi; "
		"[ \"$(cat /sys/class/net/br-lan/mtu 2>/dev/null)\" = \"%d\" ] || "
		"  ip link set br-lan mtu %d 2>/dev/null; "
		"[ \"$(cat /sys/class/net/eth0/mtu 2>/dev/null)\" = \"$ETH\" ] || "
		"  ip link set eth0 mtu \"$ETH\" 2>/dev/null",
		mtu, mtu, mtu, mtu, mtu);
	int rc = system(cmd);
	fprintf(stderr, "mtu=%d apply rc=%d\n", mtu, rc);
}
static void apply_min_rate(const char *band, int mbps)
{
	char cmd[1024];
	if (mbps <= 0)
		return;
	int floor_kbps = mbps * 1000; // uci rate lists are in kbps
	// Iterate wifi-device sections, match band, set the rate knobs.
	// (sec names parsed as field 2 before '='; band matched via uci get.)
	fmt_buf(cmd, sizeof(cmd),
		"for sec in $(uci show wireless 2>/dev/null | sed -n s/=wifi-device//p "
		"| sed s/wireless.//); do "
		"  [ \"$(uci -q get wireless.$sec.band 2>/dev/null)\" = \"%s\" ] || continue; "
		"  uci set wireless.$sec.legacy_rates=0; "
		"  uci -q delete wireless.$sec.basic_rate; "
		"  uci -q delete wireless.$sec.supported_rates; "
		"  nb=0; "
		"  for r in 6000 9000 12000 18000 24000 36000 48000 54000; do "
		"    if [ \"$r\" -ge %d ]; then "
		"      uci add_list wireless.$sec.supported_rates=$r; "
		"      [ \"$r\" -le 24000 ] && uci add_list wireless.$sec.basic_rate=$r; "
		"      nb=$((nb+1)); "
		"    fi; "
		"  done; "
		"done; uci commit wireless",
		band, floor_kbps);
	int rc = system(cmd);
	fprintf(stderr, "min_rate %s=%d apply rc=%d\n", band, mbps, rc);
}

static void apply_uci_setting(const char *key, const char *value)
{
	char cmd[512];
	// key must be section.option or section.@n.option — safe_ifaces-like check
	if (!key || !*key || !value || strchr(key, ';') || strchr(key, '\\'))
		return;
	// Values beginning with "+" are uci LISTS (add_list, one item per token);
	// the value is first cleared so repeated applies are idempotent.
	if (value[0] == '+') {
		fmt_buf(cmd, sizeof(cmd),
			"uci -q delete %s 2>/dev/null; "
			"for v in %s; do [ \"$v\" = \"+\" ] || uci add_list %s=$v; done; "
			"uci commit %s",
			key, value + 1, key, key);
	} else {
		fmt_buf(cmd, sizeof(cmd),
			"uci -q set %s='%s' 2>/dev/null && uci -q commit %s 2>/dev/null",
			key, value, key);
	}
	if (system(cmd) != 0)
		fprintf(stderr, "uci apply failed: %s\n", key);
	else
		fprintf(stderr, "uci %s=%s\n", key, value);
}

/// Enable hardware flow offloading out of the box. fw4 needs
/// flow_offloading=1 to create the flowtable and flow_offloading_hw=1 to
/// request PPE offload; if hardware is unavailable fw4 falls back to
/// software offloading. This is an AP performance default, not user policy.
static void apply_flow_offloading(void)
{
	const char *cmd =
		"[ -f /etc/config/firewall ] || exit 0; "
		"cur=$(uci -q get 'firewall.@defaults[0].flow_offloading' 2>/dev/null); "
		"curhw=$(uci -q get 'firewall.@defaults[0].flow_offloading_hw' 2>/dev/null); "
		"if [ \"$cur\" != \"1\" ] || [ \"$curhw\" != \"1\" ]; then "
		"uci -q set 'firewall.@defaults[0].flow_offloading=1'; "
		"uci -q set 'firewall.@defaults[0].flow_offloading_hw=1'; "
		"uci commit firewall; "
		"[ -x /etc/init.d/firewall ] && /etc/init.d/firewall restart 2>/dev/null; "
		"fi";
	if (system(cmd) != 0)
		fprintf(stderr, "flow offloading apply failed\n");
}

static const char *json_get_string(json_object *obj, const char *key)
{
	json_object *v = NULL;
	if (!json_object_object_get_ex(obj, key, &v))
		return NULL;
	return json_object_get_string(v);
}


static bool ip_excluded(const char *ip)
{
	if (!g_cfg.binding_exclude_ips || !*g_cfg.binding_exclude_ips)
		return false;
	char copy[256];
	copy_str(copy, sizeof(copy), g_cfg.binding_exclude_ips);
	for (char *tok = strtok(copy, ","); tok; tok = strtok(NULL, ",")) {
		while (*tok == ' ') tok++;
		if (!strcmp(tok, ip))
			return true;
	}
	return false;
}

static bool post_binding(const char *ip, const char *mac)
{
	wavetail_BindingReport msg = wavetail_BindingReport_init_zero;
	copy_str(msg.mac, sizeof(msg.mac), mac);
	copy_str(msg.ipv4, sizeof(msg.ipv4), ip);
	for (int i = 0; i < g_cfg.controller_count; i++) {
		if (agent_bus_request_pb_to(i, "POST", "/v1/agent/binding",
					    &msg, wavetail_BindingReport_fields,
					    NULL, NULL))
			return true;
	}
	fprintf(stderr, "binding report failed for %s %s\n", mac, ip);
	return false;
}

static bool post_binding6(const char *ip6, const char *mac)
{
	wavetail_BindingReport msg = wavetail_BindingReport_init_zero;
	copy_str(msg.mac, sizeof(msg.mac), mac);
	copy_str(msg.ipv6, sizeof(msg.ipv6), ip6);
	for (int i = 0; i < g_cfg.controller_count; i++) {
		if (agent_bus_request_pb_to(i, "POST", "/v1/agent/binding",
					    &msg, wavetail_BindingReport_fields,
					    NULL, NULL))
			return true;
	}
	fprintf(stderr, "binding report failed for %s %s\n", mac, ip6);
	return false;
}

/* ---- MAC->address snooping on the client bridge ----
 * The AP L2-bridges client<->controller traffic: it never ARP-resolves its
 * own STAs (proxy replies don't record the asker, transit frames bypass the
 * IP stack), so `ip neigh show dev br100` only ever contains the AP's own
 * peers. The reliable source of MAC->IP is the bridge itself: sniff ARP and
 * ND frames on binding_iface with kernel-filtered AF_PACKET sockets and
 * maintain per-address binding tables (see arp_snoop_pkt.h for the sizing
 * rule: 256 clients/radio minimum, 8 IPv4 + 32 IPv6 addresses per client).
 * Every binding is reported each cycle: the controller's entries carry a 1h
 * TTL, so a quiet client must be re-announced or its binding ages out. */

static struct snoop_pair g_v4_snoop[SNOOP_MAX_V4];
static int g_v4_snoop_n;
static struct snoop_pair g_v6_snoop[SNOOP_MAX_V6];
static int g_v6_snoop_n;
static struct uloop_timeout bindings_fast_timer;
static int g_arp_fd = -1;
static int g_nd_fd = -1;
static struct uloop_fd g_arp_ufd;
static struct uloop_fd g_nd_ufd;
static int g_snoop_announced;

/* Local interface MACs (bridge/BSS/tunnel devices). The snooper sees the
 * AP's own ARP/ND for its overlay IPs on the client bridge; reporting the
 * bridge MAC as a client makes the controller program EVPN/FDB state for
 * its own peer MAC and blackholes the tunnel. Refresh periodically because
 * tunnel/bridge devices can be recreated. */
#define SNOOP_MAX_LOCAL_MACS 64
static char g_local_macs[SNOOP_MAX_LOCAL_MACS][18];
static const char *g_local_mac_ptrs[SNOOP_MAX_LOCAL_MACS];
static int g_local_macs_n;
static int read_iface_mac(const char *ifname, char *out, size_t outlen);

/* Rebuild the local keyed-BSS map from the last applied runtime file so
 * authorize/assoc handling works immediately after an agent restart without
 * waiting for a wireless apply. The controller side persists/peer-syncs the
 * same map; this is local AP state only. */
static void populate_keyed_map_from_runtime(void)
{
	g_keyed_n = 0;
	FILE *f = fopen("/etc/wavetail/bss.runtime", "r");
	if (!f)
		return;
	char line[512];
	while (fgets(line, sizeof(line), f)) {
		char ifname[64], tm[64], sec[128];
		int vlan, splitmac, ctrl_hs;
		if (sscanf(line, "%63s %d %63s %127s %d %d",
			   ifname, &vlan, tm, sec, &splitmac, &ctrl_hs) != 6)
			continue;
		if (!ctrl_hs)
			continue;
		char mac[32];
		if (read_iface_mac(ifname, mac, sizeof(mac)) != 0)
			continue;
		unsigned int m[6];
		char extra[2];
		if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
			   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6)
			continue;
		if (g_keyed_n >= (int)(sizeof(g_keyed_map) / sizeof(g_keyed_map[0])))
			break;
		copy_str(g_keyed_map[g_keyed_n].mac,
			 sizeof(g_keyed_map[g_keyed_n].mac), mac);
		copy_str(g_keyed_map[g_keyed_n].ifname,
			 sizeof(g_keyed_map[g_keyed_n].ifname), ifname);
		g_keyed_map[g_keyed_n].splitmac = splitmac != 0;
		g_keyed_n++;
	}
	fclose(f);
}

/* Controllers persist and peer-sync these maps, but an update missed while
 * a controller was down would remain stale; re-posting is idempotent. */
static void post_keyed_and_bss_lists(void)
{
	if (!g_cfg.controller_count)
		return;
	if (g_keyed_n == 0)
		populate_keyed_map_from_runtime();
	{
		wavetail_KeyedBssList msg = wavetail_KeyedBssList_init_zero;
		for (int j = 0; j < g_keyed_n &&
		     msg.entries_count < (pb_size_t)(sizeof(msg.entries) / sizeof(msg.entries[0])); j++) {
			wavetail_KeyedBssEntry *e = &msg.entries[msg.entries_count++];
			copy_str(e->ifname, sizeof(e->ifname), g_keyed_map[j].ifname);
			copy_str(e->mac, sizeof(e->mac), g_keyed_map[j].mac);
		}
		if (msg.entries_count) {
			for (int c = 0; c < g_cfg.controller_count; c++)
				agent_bus_request_pb_to(c, "POST", "/v1/agent/keyed",
							&msg, wavetail_KeyedBssList_fields,
							NULL, NULL);
		}
	}
	{
		wavetail_BssList msg = wavetail_BssList_init_zero;
		FILE *f = fopen("/etc/wavetail/bss.runtime", "r");
		if (f) {
			char line[512];
			while (fgets(line, sizeof(line), f)) {
				char ifname[64], tm[64], sec[128];
				int vlan, splitmac, ctrl_hs;
				if (sscanf(line, "%63s %d %63s %127s %d %d",
					   ifname, &vlan, tm, sec, &splitmac, &ctrl_hs) != 6)
					continue;
				if (msg.entries_count >= (pb_size_t)(sizeof(msg.entries) / sizeof(msg.entries[0])))
					break;
				char mac[32];
				if (read_iface_mac(ifname, mac, sizeof(mac)) != 0)
					continue;
				unsigned int m[6];
				char extra[2];
				if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
					   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6)
					continue;
				wavetail_KeyedBssEntry *e = &msg.entries[msg.entries_count++];
				copy_str(e->ifname, sizeof(e->ifname), ifname);
				snprintf(e->mac, sizeof(e->mac), "%02x:%02x:%02x:%02x:%02x:%02x",
					 m[0], m[1], m[2], m[3], m[4], m[5]);
			}
			fclose(f);
		}
		if (msg.entries_count) {
			for (int c = 0; c < g_cfg.controller_count; c++)
				agent_bus_request_pb_to(c, "POST", "/v1/agent/bss",
							&msg, wavetail_BssList_fields,
							NULL, NULL);
		}
	}
}

static void snoop_local_macs_refresh(void);

/* Cap binding-report work per 30s cycle while keeping the steady-state
 * re-announcement rate of a full AP well inside one cycle (2048 STAs x 2
 * addresses / 600s ~= 7 posts/s ~= 205 per 30s cycle). */
#define SNOOP_POST_BUDGET_PER_CYCLE 1024

/* Kernel filters for the binding snooper.  The bridge is VLAN-filtering,
 * so the outer ethertype is 0x8100 for client traffic; bind ETH_P_ALL and
 * filter untagged and single-tagged frames explicitly instead of relying on
 * a protocol socket that would miss VLAN-tagged packets. */
static const struct sock_filter arp_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0806, 3, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8100, 0, 3),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 16),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0806, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

/* Kernel filter: IPv6 + ICMPv6, leaving only NS/NA (135/136) for userspace;
 * both untagged and single 802.1Q tagged frames are accepted because the
 * binding bridge is VLAN-filtering.  RA/MLD/DAD-probe noise never wakes
 * the agent. */
static const struct sock_filter nd_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86dd, 0, 7),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 20),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 58, 0, 13),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 54),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 135, 2, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 136, 1, 0),
	BPF_STMT(BPF_RET | BPF_K, 0),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 16),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86dd, 0, 6),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 24),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 58, 0, 4),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 58),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 135, 1, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 136, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};
static const unsigned int nd_bpf_len = sizeof(nd_bpf) / sizeof(nd_bpf[0]);

static void report_first_l3(const char *type, const char *mac,
			    const unsigned char *buf, int n, unsigned char bit)
{
	if (!g_cfg.controller_count || n <= 0 || n > 2048)
		return;
	unsigned char *seen = NULL;
	for (int i = 0; i < g_seen_clients_n; i++) {
		if (!strcasecmp(g_seen_clients[i].mac, mac)) {
			seen = &g_seen_clients[i].l3_reported;
			break;
		}
	}
	if (!seen || (*seen & bit))
		return;
	*seen |= bit;
	size_t cap = (size_t)n * 2 + 128;
	char *out = malloc(cap);
	if (!out)
		return;
	static const char hex[] = "0123456789abcdef";
	int off = snprintf(out, cap,
			   "{\"type\":\"%s\",\"observed_mono_ms\":%llu,\"frame\":\"",
			   type, (unsigned long long)now_ms());
	if (off < 0 || (size_t)off + (size_t)n * 2 + 3 > cap) {
		free(out);
		return;
	}
	for (int i = 0; i < n; i++) {
		out[off++] = hex[buf[i] >> 4];
		out[off++] = hex[buf[i] & 0x0f];
	}
	out[off++] = '"';
	out[off++] = '}';
	out[off] = 0;
	agent_fp_observe(out);
	free(out);
}

/* Parse an Ethernet ARP frame; record sender protocol/hardware addr. */
static void arp_snoop_frame(const unsigned char *buf, int n)
{
	char mac[18], addr[46];
	if (!arp_parse_frame(buf, n, mac, sizeof(mac), addr, sizeof(addr))) return;
	if (!snoop_mac_is_associated(mac)) return;
	if (snoop_mac_in_list(mac, g_local_mac_ptrs, g_local_macs_n)) return;
	report_first_l3("arp", mac, buf, n, 1);
	if (ip_excluded(addr)) return;
	snoop_record(g_v4_snoop, &g_v4_snoop_n, SNOOP_MAX_V4, SNOOP_MAX_V4_PER_MAC,
		     mac, addr, time(NULL));
}

/* Parse an Ethernet IPv6 NS/NA frame; record sender MAC + source address. */
static void nd_snoop_frame(const unsigned char *buf, int n)
{
	char mac[18], addr[46];
	if (!nd_parse_frame(buf, n, mac, sizeof(mac), addr, sizeof(addr))) return;
	if (!snoop_mac_is_associated(mac)) return;
	if (snoop_mac_in_list(mac, g_local_mac_ptrs, g_local_macs_n)) return;
	report_first_l3("nd", mac, buf, n, 2);
	snoop_record(g_v6_snoop, &g_v6_snoop_n, SNOOP_MAX_V6, SNOOP_MAX_V6_PER_MAC,
		     mac, addr, time(NULL));
}

/* Open an AF_PACKET socket on binding_iface with an explicit kernel filter
 * (rule 10: never a generic unfiltered socket). */
static int open_packet_socket(struct uloop_fd *ufd, uloop_fd_handler cb,
			      int ethertype, const struct sock_filter *filter,
			      unsigned int filter_len)
{
	int fd = socket(AF_PACKET, SOCK_RAW, htons(ethertype));
	if (fd < 0) return -1;
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), g_cfg.binding_iface);
	if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { close(fd); return -1; }
	if (filter) {
		struct sock_fprog prog = {
			.len = (unsigned short)filter_len,
			.filter = (struct sock_filter *)filter,
		};
		if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0) {
			/* Unfiltered would be worse than nothing: fail closed. */
			close(fd);
			return -1;
		}
	}
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = ifr.ifr_ifindex;
	sll.sll_protocol = htons(ethertype);
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	ufd->cb = cb;
	ufd->fd = fd;
	uloop_fd_add(ufd, ULOOP_READ);
	return fd;
}

static void arp_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)u; (void)events;
	unsigned char buf[1600];
	for (int i = 0; i < 64; i++) {
		int n = (int)recv(g_arp_fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n <= 0) break;
		arp_snoop_frame(buf, n);
	}
}

static void nd_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)u; (void)events;
	unsigned char buf[1600];
	for (int i = 0; i < 64; i++) {
		int n = (int)recv(g_nd_fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n <= 0) break;
		nd_snoop_frame(buf, n);
	}
}

static void arp_snoop_start(void)
{
	if (!g_cfg.binding_iface || !*g_cfg.binding_iface) return;
	snoop_local_macs_refresh();
	if (g_arp_fd < 0)
		g_arp_fd = open_packet_socket(&g_arp_ufd, arp_fd_cb, ETH_P_ALL,
					      arp_bpf, sizeof(arp_bpf) / sizeof(arp_bpf[0]));
	if (g_nd_fd < 0)
		g_nd_fd = open_packet_socket(&g_nd_ufd, nd_fd_cb, ETH_P_ALL, nd_bpf, nd_bpf_len);
	if (g_arp_fd >= 0 && g_nd_fd >= 0 && !g_snoop_announced) {
		g_snoop_announced = 1;
		fprintf(stderr, "arp/nd snooper bound to %s\n", g_cfg.binding_iface);
	}
}


/* ---- EAPoL key acquisition: sniff the air via a monitor interface on the
 * same phy/channel as the AP, parse raw 802.11 data frames, and report
 * EAPoL-Key M1/M2 to the controller, which derives the PTK from the PMK it
 * already holds (RADIUS MSK or PSK) plus the nonces. ---- */

static int hex_encode(const unsigned char *in, int n, char *out, int outsz)
{
	if (n < 0 || outsz <= 0 || n > (outsz - 1) / 2) return -1;
	static const char digits[] = "0123456789abcdef";
	for (int i = 0; i < n; i++) {
		out[i * 2] = digits[in[i] >> 4];
		out[i * 2 + 1] = digits[in[i] & 0x0f];
	}
	out[n * 2] = 0;
	return n * 2;
}

static void mac_to_str(const unsigned char *m, char *out)
{
	snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
}

static int is_eapol_llc(const unsigned char *p)
{
	return p[0] == 0xAA && p[1] == 0xAA && p[2] == 0x03 &&
	       p[3] == 0x00 && p[4] == 0x00 && p[5] == 0x00 &&
	       p[6] == 0x88 && p[7] == 0x8E;
}


static void iface_for_bssid(const unsigned char *bssid, char *out, size_t outlen)
{
	out[0] = 0;
	char want[18];
	mac_to_str(bssid, want);
	DIR *d = opendir("/sys/class/net");
	if (!d) return;
	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (e->d_name[0] == '.' || !strcmp(e->d_name, "lo")) continue;
		char path[160], addr[32];
		snprintf(path, sizeof(path), "/sys/class/net/%.15s/address", e->d_name);
		FILE *f = fopen(path, "r");
		if (!f) continue;
		if (!fgets(addr, sizeof(addr), f)) { fclose(f); continue; }
		fclose(f);
		char *nl = strchr(addr, '\n'); if (nl) *nl = 0;
		if (!strcasecmp(addr, want)) {
			copy_str(out, outlen, e->d_name);
			break;
		}
	}
	closedir(d);
}

static bool auth_hex_ok(const char *s, size_t min_bytes, size_t max_bytes)
{
	if (!s)
		return false;
	size_t n = strlen(s);
	if (n % 2 || n < min_bytes * 2 || n > max_bytes * 2)
		return false;
	for (const char *p = s; *p; p++)
		if (!isxdigit((unsigned char)*p))
			return false;
	return true;
}

static bool hostapd_auth_tx_ubus(const char *ifname, const char *mac, const char *frame_hex)
{
	if (!g_ubus || !ifname || !safe_ft_token(ifname) || !mac || !frame_hex)
		return false;
	char obj[64];
	snprintf(obj, sizeof(obj), "hostapd.%s", ifname);
	uint32_t id = 0;
	if (ubus_lookup_id(g_ubus, obj, &id) != 0)
		return false;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "addr", mac);
	blobmsg_add_string(&b, "frame", frame_hex);
	int ret = ubus_invoke(g_ubus, id, "wavetail_auth_tx", b.head, NULL, NULL, 50);
	blob_buf_free(&b);
	return ret == 0;
}

static bool hostapd_eapol_tx_ubus(const char *ifname, const char *mac,
				  const unsigned char *frame, size_t len)
{
	if (!g_ubus || !ifname || !safe_ft_token(ifname) || !mac || !frame ||
	    len < 24 + 8 + 4 || len > 2048)
		return false;
	unsigned short fc = frame[0] | (frame[1] << 8);
	if (((fc >> 2) & 3) != 2 || !(fc & 0x0200))
		return false;
	size_t off = 24;
	if (((fc >> 4) & 0xf) == 8)
		off += 2;
	if (len < off + 8 + 4 || !is_eapol_llc(frame + off))
		return false;
	char addr[18];
	mac_to_str(frame + 4, addr);
	if (strcasecmp(addr, mac) != 0)
		return false;
	const unsigned char *eapol = frame + off + 8;
	size_t eapol_len = len - off - 8;
	char eapol_hex[4097];
	if (hex_encode(eapol, (int)eapol_len, eapol_hex, sizeof(eapol_hex)) < 0)
		return false;
	char obj[64];
	snprintf(obj, sizeof(obj), "hostapd.%s", ifname);
	uint32_t id = 0;
	if (ubus_lookup_id(g_ubus, obj, &id) != 0)
		return false;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "addr", mac);
	blobmsg_add_string(&b, "eapol", eapol_hex);
	int ret = ubus_invoke(g_ubus, id, "wavetail_eapol_tx", b.head, NULL, NULL, 50);
	blob_buf_free(&b);
	return ret == 0;
}

static bool hostapd_install_key_ubus(const char *ifname, const char *mac,
				     const char *tk_hex, const char *suite)
{
	if (!g_ubus || !ifname || !safe_ft_token(ifname) || !mac || !tk_hex || !suite)
		return false;
	char obj[64];
	snprintf(obj, sizeof(obj), "hostapd.%s", ifname);
	uint32_t id = 0;
	if (ubus_lookup_id(g_ubus, obj, &id) != 0)
		return false;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "addr", mac);
	blobmsg_add_string(&b, "tk", tk_hex);
	blobmsg_add_string(&b, "suite", suite);
	int ret = ubus_invoke(g_ubus, id, "wavetail_install_key", b.head, NULL, NULL, 50);
	blob_buf_free(&b);
	return ret == 0;
}

static void inject_eap_frame(const unsigned char *frame, size_t len)
{
	if (!frame || len < 24 + 8 + 4)
		return;
	unsigned short fc = frame[0] | (frame[1] << 8);
	if (((fc >> 2) & 3) != 2 || !(fc & 0x0200))
		return;
	char addr[18], bssid[18], iface[IFNAMSIZ] = "";
	mac_to_str(frame + 4, addr);
	mac_to_str(frame + 10, bssid);
	for (int j = 0; j < g_keyed_n; j++) {
		if (!g_keyed_map[j].splitmac &&
		    !strcasecmp(g_keyed_map[j].mac, bssid)) {
			copy_str(iface, sizeof(iface), g_keyed_map[j].ifname);
			break;
		}
	}
	if (!iface[0])
		iface_for_bssid(frame + 10, iface, sizeof(iface));
	if (!iface[0])
		return;
	if (!hostapd_eapol_tx_ubus(iface, addr, frame, len))
		fprintf(stderr, "eapol tx ubus failed for %s on %s\n", addr, iface);
}

struct auth_req_ctx {
	char ifname[IFNAMSIZ];
	char mac[18];
};

static void auth_bus_cb_pb(void *vctx, bool ok, const char *status,
			   const char *body, size_t body_len)
{
	(void)status;
	struct auth_req_ctx *ctx = vctx;
	if (!ctx)
		return;
	if (!ok || !body || !body_len) {
		fprintf(stderr, "auth bus failed for %s on %s\n",
			ctx->mac, ctx->ifname);
		return;
	}
	wavetail_AuthResponse msg = wavetail_AuthResponse_init_zero;
	pb_istream_t stream = pb_istream_from_buffer((const pb_byte_t *)body, body_len);
	if (!pb_decode(&stream, wavetail_AuthResponse_fields, &msg))
		return;
	char out[1024];
	if (msg.frame.size > 0 && msg.frame.size < sizeof(out) / 2 &&
	    hex_encode(msg.frame.bytes, (int)msg.frame.size, out, sizeof(out)) >= 0 &&
	    auth_hex_ok(out, 30, 512)) {
		if (!hostapd_auth_tx_ubus(ctx->ifname, ctx->mac, out))
			fprintf(stderr, "auth tx ubus failed for %s on %s\n",
				ctx->mac, ctx->ifname);
	}
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static void relay_wavetail_auth(const char *ifname, const char *mac, const char *frame_hex)
{
	if (!ifname || !safe_ft_token(ifname) || !mac || !safe_mac_addr(mac) ||
	    !auth_hex_ok(frame_hex, 30, 512))
		return;
	size_t hlen = strlen(frame_hex);
	if (hlen % 2 || hlen / 2 > sizeof(((wavetail_AuthReport *)0)->frame.bytes))
		return;
	wavetail_AuthReport msg = wavetail_AuthReport_init_zero;
	copy_str(msg.mac, sizeof(msg.mac), mac);
	copy_str(msg.iface, sizeof(msg.iface), ifname);
	msg.frame.size = (pb_size_t)(hlen / 2);
	for (size_t i = 0; i < msg.frame.size; i++) {
		int hi = hex_nibble(frame_hex[i * 2]);
		int lo = hex_nibble(frame_hex[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			return;
		msg.frame.bytes[i] = (pb_byte_t)((hi << 4) | lo);
	}
	struct auth_req_ctx *ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return;
	copy_str(ctx->ifname, sizeof(ctx->ifname), ifname);
	copy_str(ctx->mac, sizeof(ctx->mac), mac);
	agent_bus_request_pb("POST", "/v1/agent/auth", &msg,
			     wavetail_AuthReport_fields, auth_bus_cb_pb, ctx);
}

/* Report an EAPoL frame found in a raw 802.11 data frame. For
 * controller-handshake non-split-MAC BSSes the agent relays EAP/EAPOL-Start/
 * Logoff to /v1/agent/eap and EAPOL-Key frames to /v1/agent/eapol; split-MAC
 * controller-handshake BSSes are handled entirely over the controller raw
 * path, and AP-handshake BSSes keep the existing EAPOL-Key M1/M2 reporting. */
static void eapol_report_80211(const unsigned char *f, int len, const char *iface)
{
	if (len < 26 + 8 + 4) return;
	unsigned short fc = f[0] | (f[1] << 8);
	unsigned short type = (fc >> 2) & 3;
	if (type != 2) return;                       /* data only */
	int qos = ((fc >> 4) & 0xf) == 8;            /* subtype = QoS data */
	int hlen = 24 + (qos ? 2 : 0);
	if (!is_eapol_llc(f + hlen)) return;
	const unsigned char *eapol = f + hlen + 8;
	int eapol_len = len - hlen - 8;
	if (eapol_len < 4) return;

	const unsigned char *addr1 = f + 4, *addr2 = f + 10;
	char src[18], dst[18], bstr[18];
	mac_to_str(addr2, src);
	mac_to_str(addr1, dst);
	const unsigned char *bssid = (fc & 0x0100) ? addr1 : addr2;
	mac_to_str(bssid, bstr);
	struct handshake_bss_entry *hs = NULL;
	for (int j = 0; j < g_keyed_n; j++) {
		if (!strcasecmp(g_keyed_map[j].mac, bstr)) {
			hs = &g_keyed_map[j];
			break;
		}
	}
	if (hs && !hs->splitmac) {
		/* Client -> AP only: the controller builds and injects the
		 * AP -> client EAP/EAPOL-Key frames itself. */
		if (!(fc & 0x0100)) return;
		if (eapol[1] == 3) {
			if (eapol_len < 99 || eapol[4] != 2) return;
			if (eapol_len > (int)sizeof(((wavetail_EapolReport *)0)->frame.bytes))
				return;
			wavetail_EapolReport msg = wavetail_EapolReport_init_zero;
			copy_str(msg.src, sizeof(msg.src), src);
			copy_str(msg.dst, sizeof(msg.dst), dst);
			copy_str(msg.iface, sizeof(msg.iface), hs->ifname);
			msg.frame.size = (pb_size_t)eapol_len;
			memcpy(msg.frame.bytes, eapol, (size_t)eapol_len);
			agent_bus_request_pb("POST", "/v1/agent/eapol", &msg,
					     wavetail_EapolReport_fields, assoc_bus_cb_pb, NULL);
			return;
		}
		if (eapol[1] == 0 || eapol[1] == 1 || eapol[1] == 2) {
			if (len > (int)sizeof(((wavetail_EapReport *)0)->frame.bytes))
				return;
			wavetail_EapReport msg = wavetail_EapReport_init_zero;
			copy_str(msg.iface, sizeof(msg.iface), hs->ifname);
			msg.frame.size = (pb_size_t)len;
			memcpy(msg.frame.bytes, f, (size_t)len);
			agent_bus_request_pb("POST", "/v1/agent/eap", &msg,
					     wavetail_EapReport_fields, eap_bus_cb_pb, NULL);
		}
		return;
	}
	if (eapol_len < 99 || eapol[1] != 3 || eapol[4] != 2) return;
	if (hs && hs->splitmac)
		return;

	char bss_iface[IFNAMSIZ];
	iface_for_bssid(bssid, bss_iface, sizeof(bss_iface));
	if (!bss_iface[0]) return;
	iface = bss_iface;
	if (eapol_len > (int)sizeof(((wavetail_EapolReport *)0)->frame.bytes))
		return;
	wavetail_EapolReport msg = wavetail_EapolReport_init_zero;
	copy_str(msg.src, sizeof(msg.src), src);
	copy_str(msg.dst, sizeof(msg.dst), dst);
	if (iface && iface[0])
		copy_str(msg.iface, sizeof(msg.iface), iface);
	msg.frame.size = (pb_size_t)eapol_len;
	memcpy(msg.frame.bytes, eapol, (size_t)eapol_len);
	agent_bus_request_pb("POST", "/v1/agent/eapol", &msg,
			     wavetail_EapolReport_fields, assoc_bus_cb_pb, NULL);
}
#define MAX_EAPOL 64
struct eapol_mon {
	int fd;
	time_t active_until;
	struct uloop_fd ufd;
	char iface[IFNAMSIZ];
	char phy[IFNAMSIZ];
	char mon[IFNAMSIZ];
};
static struct eapol_mon g_eapol[MAX_EAPOL];
static bool g_eapol_init;
static int g_eapol_seen;

static void eapol_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	int fd = u->fd;
	const char *iface = NULL;
	for (int i = 0; i < MAX_EAPOL; i++) {
		if (g_eapol[i].fd == fd) {
			iface = g_eapol[i].iface;
			break;
		}
	}
	unsigned char buf[2560];
	for (int i = 0; i < 256; i++) {
		int n = (int)recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n <= 0) break;
		++g_eapol_seen;
		int rtlen = buf[2] | (buf[3] << 8);
		if (rtlen < 8 || rtlen >= n) continue;
		eapol_report_80211(buf + rtlen, n - rtlen, iface);
	}
}

/* Keep the monitor socket from copying every data frame into userspace.
 * Radiotap length is little-endian at offset 2; compute X = rtlen, then
 * require a data frame (type bits 2-3 = 2) whose LLC ethertype is EAPoL
 * (0x888e) at either the 24-byte or 26-byte (QoS) 802.11 header offset. */
static void eapol_attach_filter(int fd)
{
	struct sock_filter code[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 2),
		BPF_STMT(BPF_ST, 0),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 3),
		BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 8),
		BPF_STMT(BPF_LDX | BPF_MEM, 0),
		BPF_STMT(BPF_ALU | BPF_OR | BPF_X, 0),
		BPF_STMT(BPF_MISC | BPF_TAX, 0),
		BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0),
		BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0c),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x08, 0, 4),
		BPF_STMT(BPF_LD | BPF_H | BPF_IND, 30),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x888e, 3, 0),
		BPF_STMT(BPF_LD | BPF_H | BPF_IND, 32),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x888e, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, 0),
		BPF_STMT(BPF_RET | BPF_K, 0xffff),
	};
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof(code) / sizeof(code[0])),
		.filter = code,
	};
	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0)
		fprintf(stderr, "eapol filter attach failed: %s\n", strerror(errno));
}

static bool iface_has_station(const char *iface)
{
	char cmd[256];
	fmt_buf(cmd, sizeof(cmd),
		"iw dev %s station dump 2>/dev/null | grep -q '^Station'", iface);
	return system(cmd) == 0;
}

static int eapol_open_monitor(struct eapol_mon *m, const char *iface)
{
	char cmd[768];
	copy_str(m->iface, sizeof(m->iface), iface);
	/* Derive the phy from sysfs (works for arbitrary BSS ifnames such as
	 * w2v5/w5v102); fall back to the legacy phy1-ap0 naming scheme. */
	m->phy[0] = 0;
	char phypath[160];
	snprintf(phypath, sizeof(phypath), "/sys/class/net/%.15s/phy80211", iface);
	char link[256];
	ssize_t ln = readlink(phypath, link, sizeof(link) - 1);
	if (ln > 0) {
		link[ln] = 0;
		char *base = strrchr(link, '/');
		base = base ? base + 1 : link;
		if (!strncmp(base, "phy", 3))
			copy_str(m->phy, sizeof(m->phy), base);
	}
	if (!m->phy[0]) {
		copy_str(m->phy, sizeof(m->phy), iface);
		char *dash = strchr(m->phy, '-');
		if (dash) *dash = 0;
	}
	const char *suffix = m->phy;
	if (!strncmp(suffix, "phy", 3)) suffix += 3;
	snprintf(m->mon, sizeof(m->mon), "mon%.*s", (int)sizeof(m->mon) - 4, suffix);
	/* Reuse an existing monitor on this phy: multiple non-keyed BSSes
	 * can share one phy, and recreating monX would break the other
	 * socket bound to it. */
	bool shared = false;
	for (int i = 0; i < MAX_EAPOL; i++) {
		if (&g_eapol[i] != m && g_eapol[i].fd >= 0 &&
		    g_eapol[i].mon[0] && !strcmp(g_eapol[i].mon, m->mon)) {
			shared = true;
			break;
		}
	}
	if (!shared) {
		/* Recreate the monitor on this phy (name is phy-derived) and copy
		 * the current AP channel. Retries harmlessly until the driver/phy
		 * exists. */
		fmt_buf(cmd, sizeof(cmd),
			"iw dev %s del 2>/dev/null; "
			"iw phy %s interface add %s type monitor && "
			"ip link set %s up && "
			"chan=$(iw dev %s info 2>/dev/null | awk '/channel/ {print $2; exit}'); "
			"[ -n \"$chan\" ] && iw dev %s set channel $chan 2>/dev/null; true",
			m->mon, m->phy, m->mon, m->mon, m->iface, m->mon);
		if (system(cmd) != 0) return -1;
	}
	int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (fd < 0) return -1;
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), m->mon);
	if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { close(fd); return -1; }
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = ifr.ifr_ifindex;
	sll.sll_protocol = htons(ETH_P_ALL);
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	eapol_attach_filter(fd);
	int rcvbuf = 4 * 1024 * 1024;
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
	int flags = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	memset(&m->ufd, 0, sizeof(m->ufd));
	m->ufd.cb = eapol_fd_cb;
	m->ufd.fd = fd;
	uloop_fd_add(&m->ufd, ULOOP_READ);
	m->fd = fd;
	fprintf(stderr, "eapol sniffer bound to %s (%s)\n", m->mon, m->iface);
	return 0;
}

static void eapol_close_monitor(int idx)
{
	struct eapol_mon *m = &g_eapol[idx];
	if (m->fd >= 0) {
		uloop_fd_delete(&m->ufd);
		close(m->fd);
		m->fd = -1;
	}
	if (m->mon[0]) {
		bool shared = false;
		for (int j = 0; j < MAX_EAPOL; j++) {
			if (j != idx && g_eapol[j].fd >= 0 && g_eapol[j].mon[0] &&
			    !strcmp(g_eapol[j].mon, m->mon)) {
				shared = true;
				break;
			}
		}
		if (!shared) {
			char cmd[128];
			fmt_buf(cmd, sizeof(cmd), "iw dev %s del 2>/dev/null || true", m->mon);
			(void)system(cmd);
		}
		m->mon[0] = 0;
	}
	m->iface[0] = 0;
	m->phy[0] = 0;
}

static bool eapol_mon_name_for(const char *iface, char *mon, size_t monlen)
{
	char phypath[160], link[256];
	snprintf(phypath, sizeof(phypath), "/sys/class/net/%.15s/phy80211", iface);
	ssize_t ln = readlink(phypath, link, sizeof(link) - 1);
	if (ln <= 0) return false;
	link[ln] = 0;
	char *base = strrchr(link, '/');
	base = base ? base + 1 : link;
	if (strncmp(base, "phy", 3) != 0) return false;
	snprintf(mon, monlen, "mon%s", base + 3);
	return true;
}

static bool eapol_list_has_iface(const char *list, const char *iface)
{
	size_t n = strlen(iface);
	const char *p = list;
	while (*p) {
		while (*p == ',' || *p == ' ' || *p == '\t') p++;
		const char *start = p;
		while (*p && *p != ',') p++;
		const char *end = p;
		while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
		if ((size_t)(end - start) == n && !strncmp(start, iface, n))
			return true;
	}
	return false;
}

/* Non-split-MAC BSSes need EAPoL sniffing on an air monitor:
 * - AP-handshake BSSes report M1/M2 so the controller can track their TK;
 * - controller-handshake BSSes relay EAP/EAPOL to the controller (the AP
 *   holds no EAP authenticator or 4-way state machine).
 * Split-MAC controller-handshake BSSes handle EAPOL entirely in the
 * controller raw path, so they get no monitor. Add every splitmac=0
 * profile ifname from bss.runtime automatically instead of maintaining a
 * static list in agent.conf. Dynamic-VLAN entries have five fields and are
 * skipped by the six-field parse. */
static void eapol_append_nonsplit_ifaces(char *list, size_t len)
{
	FILE *f = fopen("/etc/wavetail/bss.runtime", "r");
	if (!f) return;
	char line[512];
	while (fgets(line, sizeof(line), f)) {
		char ifname[64], tm[64], sec[128];
		int vlan, splitmac, ctrl_hs;
		if (sscanf(line, "%63s %d %63s %127s %d %d",
			   ifname, &vlan, tm, sec, &splitmac, &ctrl_hs) != 6)
			continue;
		if (splitmac || !ifname[0]) continue;
		if (eapol_list_has_iface(list, ifname)) continue;
		size_t cur = strlen(list);
		if (cur + 1 + strlen(ifname) >= len) continue;
		if (cur) list[cur++] = ',';
		strcpy(list + cur, ifname);
	}
	fclose(f);
}

static void poll_eapol(void)
{
	if (!g_cfg.controller_count || !g_bss_map_ready)
		return;
	if (!g_eapol_init) {
		for (int i = 0; i < MAX_EAPOL; i++) g_eapol[i].fd = -1;
		g_eapol_init = true;
	}
	char list[1024] = "";
	eapol_append_nonsplit_ifaces(list, sizeof(list));
	if (!list[0]) return;
	char *save = NULL;
	int idx = 0;
	for (char *tok = strtok_r(list, ",", &save); tok && idx < MAX_EAPOL;
	     tok = strtok_r(NULL, ",", &save), idx++) {
		while (*tok == ' ' || *tok == '\t') tok++;
		char *e = tok + strlen(tok);
		while (e > tok && (e[-1] == ' ' || e[-1] == '\t')) *--e = 0;
		if (!*tok) continue;
		struct eapol_mon *m = &g_eapol[idx];
		if (!m->iface[0])
			copy_str(m->iface, sizeof(m->iface), tok);
		if (m->fd < 0) {
			if (!iface_has_station(tok)) {
				char mon[IFNAMSIZ], cmd[128];
				if (eapol_mon_name_for(tok, mon, sizeof(mon))) {
					bool shared = false;
					for (int j = 0; j < MAX_EAPOL; j++)
						if (j != idx && g_eapol[j].fd >= 0 &&
						    g_eapol[j].mon[0] && !strcmp(g_eapol[j].mon, mon))
							shared = true;
					if (!shared) {
						fmt_buf(cmd, sizeof(cmd), "iw dev %s del 2>/dev/null || true", mon);
						(void)system(cmd);
					}
				}
				continue;
			}
			if (eapol_open_monitor(m, tok) < 0) continue;
		} else {
			if (time(NULL) >= m->active_until && !iface_has_station(tok)) {
				eapol_close_monitor(idx);
				continue;
			}
			/* Keep the monitor on the AP's current channel. */
			char cmd[384];
			fmt_buf(cmd, sizeof(cmd),
				"chan=$(iw dev %s info 2>/dev/null | awk '/channel/ {print $2; exit}'); "
				"[ -n \"$chan\" ] && iw dev %s set channel $chan 2>/dev/null; true",
				m->iface, m->mon);
			(void)system(cmd);
		}
	}
}

static void eapol_activate_iface(const char *iface)
{
	if (!g_cfg.controller_count || !g_bss_map_ready || !iface || !*iface ||
	    ifname_is_splitmac(iface))
		return;
	if (!g_eapol_init) {
		for (int i = 0; i < MAX_EAPOL; i++) g_eapol[i].fd = -1;
		g_eapol_init = true;
	}
	struct eapol_mon *slot = NULL;
	for (int i = 0; i < MAX_EAPOL; i++) {
		struct eapol_mon *m = &g_eapol[i];
		if (m->iface[0] && strcmp(m->iface, iface) == 0) {
			slot = m;
			break;
		}
		if (!m->iface[0] && !slot)
			slot = m;
	}
	if (!slot)
		return;
	if (!slot->iface[0])
		copy_str(slot->iface, sizeof(slot->iface), iface);
	slot->active_until = time(NULL) + 15;
	if (slot->fd < 0) {
		if (eapol_open_monitor(slot, iface) < 0)
			fprintf(stderr, "eapol monitor open failed for %s\n", iface);
	}
}

static void eapol_deactivate_if_idle(const char *iface)
{
	if (!iface || !*iface)
		return;
	for (int i = 0; i < MAX_EAPOL; i++) {
		struct eapol_mon *m = &g_eapol[i];
		if (!m->iface[0] || strcmp(m->iface, iface) != 0)
			continue;
		if (m->fd >= 0 && !iface_has_station(iface))
			eapol_close_monitor(i);
		return;
	}
}

static struct uloop_timeout eapol_idle_timer;
static void eapol_idle_cb(struct uloop_timeout *timer)
{
	for (int i = 0; i < MAX_EAPOL; i++) {
		struct eapol_mon *m = &g_eapol[i];
		if (m->fd >= 0 && m->iface[0] && time(NULL) >= m->active_until &&
		    !iface_has_station(m->iface))
			eapol_close_monitor(i);
	}
	uloop_timeout_set(timer, 1000);
}

static void poll_bindings(void)
{
	if (!g_cfg.report_bindings || !g_cfg.binding_iface || !*g_cfg.binding_iface)
		return;
	arp_snoop_start();
	// Report bindings to the controller. Requests are protobuf frames on the
	// pooled mTLS bus, so cost is dominated by request count, not
	// frame volume: each pair is re-posted only when new/changed or when
	// its 10-min refresh falls due (controller TTL is 1h), bounded by a
	// per-cycle budget so a cold restart drains its backlog gradually
	// instead of stalling the single-threaded agent loop. Entries whose
	// client has been silent for > 1h are stale: skip, they will age out.
	time_t now = time(NULL);
	int budget4 = SNOOP_POST_BUDGET_PER_CYCLE / 2;
	int budget6 = SNOOP_POST_BUDGET_PER_CYCLE - budget4;
	for (int i = 0; i < g_v4_snoop_n && budget4 > 0; i++) {
		if (now - g_v4_snoop[i].seen > 3600) continue; // stale entry
		if (!snoop_needs_post(g_v4_snoop[i].seen, g_v4_snoop[i].posted, now)) continue;
		if (post_binding(g_v4_snoop[i].addr, g_v4_snoop[i].mac)) {
			g_v4_snoop[i].posted = now;
			budget4--;
		} else break; // controller(s) unreachable: retry next cycle
	}
	for (int i = 0; i < g_v6_snoop_n && budget6 > 0; i++) {
		if (now - g_v6_snoop[i].seen > 3600) continue; // stale entry
		if (!snoop_needs_post(g_v6_snoop[i].seen, g_v6_snoop[i].posted, now)) continue;
		if (post_binding6(g_v6_snoop[i].addr, g_v6_snoop[i].mac)) {
			g_v6_snoop[i].posted = now;
			budget6--;
		} else break;
	}
	g_bindings_dirty = 0;
}


static bool json_get_bool_or(json_object *obj, const char *key, bool def)
{
	json_object *v = NULL;
	if (!json_object_object_get_ex(obj, key, &v))
		return def;
	return json_object_get_boolean(v);
}

static int read_iface_mac(const char *ifname, char *out, size_t outlen)
{
	char path[128];
	snprintf(path, sizeof(path), "/sys/class/net/%.15s/address", ifname);
	FILE *f = fopen(path, "r");
	if (!f) return -1;
	if (!fgets(out, (int)outlen, f)) { fclose(f); return -1; }
	fclose(f);
	char *nl = strchr(out, '\n');
	if (nl) *nl = 0;
	return 0;
}

static void snoop_local_macs_refresh(void)
{
	g_local_macs_n = 0;
	DIR *d = opendir("/sys/class/net");
	if (!d)
		return;
	struct dirent *e;
	while ((e = readdir(d)) && g_local_macs_n < SNOOP_MAX_LOCAL_MACS) {
		if (e->d_name[0] == '.')
			continue;
		char mac[18];
		if (read_iface_mac(e->d_name, mac, sizeof(mac)) != 0)
			continue;
		if (strlen(mac) != 17)
			continue;
		for (char *p = mac; *p; p++)
			*p = (char)tolower((unsigned char)*p);
		copy_str(g_local_macs[g_local_macs_n], sizeof(g_local_macs[0]), mac);
		g_local_mac_ptrs[g_local_macs_n] = g_local_macs[g_local_macs_n];
		g_local_macs_n++;
	}
	closedir(d);
}

static void tsv_sanitize(const char *in, char *out, size_t cap)
{
	size_t o = 0;
	for (const char *p = in; p && *p && o + 1 < cap; p++) {
		char c = *p;
		if (c == '\t' || c == '\r' || c == '\n')
			c = ' ';
		out[o++] = c;
	}
	if (cap)
		out[o] = 0;
}

static void write_bss_identity(json_object *profiles_arr)
{
	const char *tmp = "/etc/wavetail/bss.identity.tmp";
	FILE *fi = fopen(tmp, "w");
	if (!fi)
		return;
	char apname[64], bandbuf[8], ssidbuf[128];
	tsv_sanitize(agent_ap_name(), apname, sizeof(apname));
	fprintf(fi, "ap\t%s\n", apname);
	size_t n = json_object_array_length(profiles_arr);
	for (size_t i = 0; i < n && i < 64; i++) {
		json_object *pf = json_object_array_get_idx(profiles_arr, i);
		if (!pf || json_object_get_type(pf) != json_type_object)
			continue;
		const char *tm = canonical_tunnel_mode(json_get_string(pf, "tunnel_mode"));
		if (!tm || (strcmp(tm, "local-breakout") && strcmp(tm, "local_breakout")))
			continue;
		const char *ifname = json_get_string(pf, "ifname");
		const char *ssid = json_get_string(pf, "ssid");
		const char *band = json_get_string(pf, "band");
		if (!ifname || !safe_ifaces(ifname) || strchr(ifname, ',') ||
		    strlen(ifname) >= IFNAMSIZ)
			continue;
		char bssid[32] = "";
		if (read_iface_mac(ifname, bssid, sizeof(bssid)) != 0)
			bssid[0] = 0;
		tsv_sanitize(ssid, ssidbuf, sizeof(ssidbuf));
		tsv_sanitize(band ? band : "", bandbuf, sizeof(bandbuf));
		int vlan = 0;
		json_object *vo = NULL;
		if (json_object_object_get_ex(pf, "vlan", &vo) && vo &&
		    json_object_get_type(vo) == json_type_int)
			vlan = json_object_get_int(vo);
		fprintf(fi, "%s\t%d\t%s\t%s\t%s\n", ifname, vlan,
			bandbuf, bssid, ssidbuf);
	}
	bool ok = (fclose(fi) == 0);
	if (!ok || rename(tmp, "/etc/wavetail/bss.identity") != 0) {
		unlink(tmp);
		fprintf(stderr, "bss.identity write failed\n");
	}
}

static FILE *open_wavetail_param(const char *const *paths, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		FILE *f = fopen(paths[i], "w");
		if (f)
			return f;
	}
	return NULL;
}

static bool wait_bss_ifaces_present(char gre_ifnames[64][32], int ngre,
				    char keyed_ifnames[64][32], int nkeyed,
				    int timeout_ms)
{
	for (int waited = 0; waited <= timeout_ms; waited += 200) {
		bool all = true;
		for (int j = 0; j < ngre && all; j++) {
			char mac[32];
			if (read_iface_mac(gre_ifnames[j], mac, sizeof(mac)) != 0)
				all = false;
		}
		for (int j = 0; j < nkeyed && all; j++) {
			char mac[32];
			if (read_iface_mac(keyed_ifnames[j], mac, sizeof(mac)) != 0)
				all = false;
		}
		if (all)
			return true;
		agent_wait_ms(200);
	}
	return false;
}

/* Seed the driver's raw/keyed BSSID module params from the currently
 * present BSS netdevs before wifi reconf. The driver reads these lists when
 * starting each vdev, so per-BSS HW-crypto disable flags for raw BSSes are
 * only applied if the list is already populated before vdev start. The
 * post-reconf write refreshes the lists with the final MACs. */
static bool write_bss_params_if_present(char gre_ifnames[64][32], int ngre)
{
	if (ngre <= 0)
		return false;
	char raw[2048] = "";
	char keyed[2048] = "";
	for (int j = 0; j < ngre; j++) {
		char mac[32];
		if (read_iface_mac(gre_ifnames[j], mac, sizeof(mac)) != 0)
			return false;
		if (raw[0])
			strncat(raw, ",", sizeof(raw) - strlen(raw) - 1);
		strncat(raw, mac, sizeof(raw) - strlen(raw) - 1);
	}
	/* Split-MAC (gre-raw-crypted) BSSes are exactly the controller-handshake
	 * BSSes whose data crypto lives on the controller; the driver keyed list
	 * must contain only these, never non-split-MAC controller-handshake BSSes. */
	copy_str(keyed, sizeof(keyed), raw);
	static const char *const raw_param_paths[] = {
		"/sys/module/mt76/parameters/wavetail_raw_bssids",
		"/sys/module/ath12k/parameters/wavetail_raw_bssids",
		"/sys/module/ath12k_wifi7/parameters/wavetail_raw_bssids",
	};
	static const char *const keyed_param_paths[] = {
		"/sys/module/mt76/parameters/wavetail_keyed_bssids",
		"/sys/module/ath12k/parameters/wavetail_keyed_bssids",
		"/sys/module/ath12k_wifi7/parameters/wavetail_keyed_bssids",
	};
	FILE *fr = open_wavetail_param(raw_param_paths,
				       sizeof(raw_param_paths) / sizeof(raw_param_paths[0]));
	if (fr) {
		if (fputs(raw, fr) == EOF || fputc('\n', fr) == EOF || fclose(fr) != 0)
			fprintf(stderr, "ERROR: pre-reconf wavetail_raw_bssids param write rejected\n");
	}
	fr = open_wavetail_param(keyed_param_paths,
				 sizeof(keyed_param_paths) / sizeof(keyed_param_paths[0]));
	if (fr) {
		if (fputs(keyed, fr) == EOF || fputc('\n', fr) == EOF || fclose(fr) != 0)
			fprintf(stderr, "ERROR: pre-reconf wavetail_keyed_bssids param write rejected\n");
	}
	return true;
}

struct hostapd_bss_map {
	char ifname[IFNAMSIZ];
	char bssid[18];
};

/* Read ifname -> BSSID from hostapd's generated runtime configs.  Only
 * configs written at or after min_mtime are considered so a reconf never
 * matches the previous generation's config. */
static int load_hostapd_bssids(struct hostapd_bss_map *map, int max,
			       const struct timespec *min_mtime)
{
	int n = 0;
	DIR *d = opendir("/var/run");
	if (!d)
		return 0;
	struct dirent *e;
	while ((e = readdir(d)) && n < max) {
		if (strncmp(e->d_name, "hostapd-", 8) != 0)
			continue;
		size_t namelen = strlen(e->d_name);
		if (namelen < 13 || strcmp(e->d_name + namelen - 5, ".conf") != 0)
			continue;
		char path[256];
		if (snprintf(path, sizeof(path), "/var/run/%s", e->d_name) >= (int)sizeof(path))
			continue;
		struct stat st;
		if (stat(path, &st) != 0)
			continue;
		if (min_mtime &&
		    (st.st_mtim.tv_sec < min_mtime->tv_sec ||
		     (st.st_mtim.tv_sec == min_mtime->tv_sec &&
		      st.st_mtim.tv_nsec < min_mtime->tv_nsec)))
			continue;
		FILE *f = fopen(path, "r");
		if (!f)
			continue;
		char cur[IFNAMSIZ] = "";
		char line[256];
		while (fgets(line, sizeof(line), f)) {
			char *nl = strchr(line, '\n');
			if (nl)
				*nl = 0;
			if (!strncmp(line, "interface=", 10)) {
				copy_str(cur, sizeof(cur), line + 10);
			} else if (!strncmp(line, "bss=", 4)) {
				copy_str(cur, sizeof(cur), line + 4);
			} else if (!strncmp(line, "bssid=", 6) && cur[0]) {
				bool dup = false;
				for (int i = 0; i < n; i++) {
					if (!strcmp(map[i].ifname, cur)) {
						dup = true;
						break;
					}
				}
				if (!dup) {
					copy_str(map[n].ifname, sizeof(map[n].ifname), cur);
					copy_str(map[n].bssid, sizeof(map[n].bssid), line + 6);
					n++;
				}
			}
		}
		fclose(f);
	}
	closedir(d);
	return n;
}

static bool hostapd_bssid_for(const struct hostapd_bss_map *map, int n,
			      const char *ifname, char *out, size_t outlen)
{
	for (int i = 0; i < n; i++) {
		if (!strcmp(map[i].ifname, ifname)) {
			copy_str(out, outlen, map[i].bssid);
			return true;
		}
	}
	return false;
}

/* Drop air monitors for ifaces that became split-MAC controller-handshake
 * BSSes: the controller raw path handles their EAPOL, so an air monitor on
 * the shared phy is pure churn. Non-split-MAC controller-handshake BSSes
 * keep the monitor for the agent EAP/EAPOL relay. */
static void eapol_drop_keyed_monitors(void)
{
	for (int i = 0; i < MAX_EAPOL; i++) {
		struct eapol_mon *m = &g_eapol[i];
		if (!m->iface[0] || !ifname_is_splitmac(m->iface))
			continue;
		eapol_close_monitor(i);
	}
}

static int apply_profiles_multi(json_object *root, json_object *profiles_arr, json_object *vlans_obj)
{
	(void)root;
	g_bss_map_ready = false;
	char desired_secs[64][64];
	int ndes = 0;
	char gre_ifnames[64][32];
	int ngre = 0;
	char keyed_ifnames[64][32];
	int nkeyed = 0;
	char ft_ifnames[64][32];
	int nft = 0;
	char sae_ifnames[64][32];
	int nsae = 0;
	char pmksa_ifnames[64][32];
	int npmksa = 0;
	char wait_ifnames[64][32];
	int nwait = 0;
	char dvif_wait[256][IFNAMSIZ];
	int ndvif_wait = 0;

	FILE *fv = fopen("/etc/wavetail/vlans.runtime", "w");
	if (fv) {
		json_object_object_foreach(vlans_obj, vkey, vval) {
			const char *tm = json_get_string(vval, "tunnel_mode");
			json_object *vni_o = NULL;
			int vni = -1;
			if (json_object_object_get_ex(vval, "vni", &vni_o) && vni_o)
				vni = json_object_get_int(vni_o);
			if (tm && safe_value(tm))
				fprintf(fv, "%s %s %d %d\n", vkey, tm, vni, 0);
		}
		fclose(fv);
	}
	FILE *fb = fopen("/etc/wavetail/bss.runtime", "w");
	FILE *fs = fopen("/etc/wavetail/bss.sections", "w");
	size_t n = json_object_array_length(profiles_arr);
	for (size_t i = 0; i < n && ndes < 64; i++) {
		json_object *pf = json_object_array_get_idx(profiles_arr, i);
		if (!pf || json_object_get_type(pf) != json_type_object) continue;
		const char *sec = json_get_string(pf, "ifaces");
		const char *ifname = json_get_string(pf, "ifname");
		const char *device = json_get_string(pf, "device");
		const char *ssid = json_get_string(pf, "ssid");
		const char *enc = json_get_string(pf, "encryption");
		const char *key = json_get_string(pf, "key");
		const char *tm = canonical_tunnel_mode(json_get_string(pf, "tunnel_mode"));
		const char *country = json_get_string(pf, "country");
		bool splitmac = tm && !strcmp(tm, "gre-raw-crypted");
		json_object *vlan_o = NULL;
		int vlan = -1;
		if (json_object_object_get_ex(pf, "vlan", &vlan_o) && vlan_o)
			vlan = json_object_get_int(vlan_o);
		bool controller_handshake = json_get_bool_or(pf, "controller_handshake", false);
		bool ftm_responder = json_get_bool_or(pf, "ftm_responder", false);
		bool dynamic_vlan = json_get_bool_or(pf, "dynamic_vlan", false);
		json_object *dv_arr = NULL;
		bool have_dv = json_object_object_get_ex(pf, "dynamic_vlans", &dv_arr) &&
			       dv_arr && json_object_get_type(dv_arr) == json_type_array;
		bool client_isolation = json_get_bool_or(pf, "client_isolation", false);
		bool ft = json_get_bool_or(pf, "ft", false);
		bool okc = json_get_bool_or(pf, "okc", false);
		bool hidden_ssid = json_get_bool_or(pf, "hidden_ssid", false);
		const char *owe_transition_ifname = json_get_string(pf, "owe_transition_ifname");
		const char *ft_md = json_get_string(pf, "mobility_domain");
		const char *ft_r0 = json_get_string(pf, "r0kh_id");
		if (!sec || !safe_ifaces(sec) || !ifname || !safe_ifaces(ifname) ||
		    !device || !safe_ifaces(device) || !ssid || !safe_value(ssid) ||
		    !enc || !safe_value(enc) || !key || !safe_value(key))
			continue;
		copy_str(desired_secs[ndes], sizeof(desired_secs[ndes]), sec);
		ndes++;
		copy_str(wait_ifnames[nwait], sizeof(wait_ifnames[nwait]), ifname);
		nwait++;
		if (tm && !strcmp(tm, "gre-raw-crypted")) {
			copy_str(gre_ifnames[ngre], sizeof(gre_ifnames[ngre]), ifname);
			ngre++;
		}
		/* Controller-handshake BSSes are tracked so the agent can authorize
		 * stations on the controller's behalf; split-MAC is derived from
		 * tunnel_mode and only those BSSes enter the driver raw/keyed
		 * BSSID lists. */
		if (controller_handshake && nkeyed < (int)(sizeof(keyed_ifnames) / sizeof(keyed_ifnames[0]))) {
			copy_str(keyed_ifnames[nkeyed], sizeof(keyed_ifnames[nkeyed]), ifname);
			nkeyed++;
		}
		if (ft && nft < (int)(sizeof(ft_ifnames) / sizeof(ft_ifnames[0]))) {
			copy_str(ft_ifnames[nft], sizeof(ft_ifnames[nft]), ifname);
			nft++;
		}
		if (((enc_is_sae(enc) && !controller_handshake) || enc_is_owe(enc)) &&
		    nsae < (int)(sizeof(sae_ifnames) / sizeof(sae_ifnames[0]))) {
			copy_str(sae_ifnames[nsae], sizeof(sae_ifnames[nsae]), ifname);
			nsae++;
		}
		if (!splitmac && (ft || (okc && !controller_handshake)) &&
		    npmksa < (int)(sizeof(pmksa_ifnames) / sizeof(pmksa_ifnames[0]))) {
			snprintf(pmksa_ifnames[npmksa], sizeof(pmksa_ifnames[npmksa]),
				 "%s", ifname);
			npmksa++;
		}
		if (fb && tm && safe_value(tm))
			fprintf(fb, "%s %d %s %s %d %d\n", ifname, vlan, tm, sec,
				splitmac ? 1 : 0,
				controller_handshake ? 1 : 0);
		if (fs) fprintf(fs, "%s\n", sec);
		/* Dynamic VLAN (AP-authenticated BSS): hostapd creates one AP_VLAN
		 * interface per declared allowlist VLAN up front from vlan_file;
		 * tunnel-setup bridges each per its VLAN's tunnel mode via the
		 * bss.runtime entries written here. Controller-handshake profiles
		 * carry the VLAN policy in controller state instead (hostapd does
		 * not run its own EAP/4WH), so only AP-handshake profiles get
		 * hostapd dynamic_vlan. */
		char cmd[1024];
		fmt_buf(cmd, sizeof(cmd),
			"for opt in dynamic_vlan vlan_file vlan_naming vlan_no_bridge "
			"vlan_bridge vlan_tagged_interface; do "
			"uci -q delete wireless.%s.$opt; done", sec);
		(void)system(cmd);
		if (dynamic_vlan && !controller_handshake && have_dv) {
			char dvpath[160], dvtmp[200];
			int np = snprintf(dvpath, sizeof(dvpath), "/etc/wavetail/dvlan-%s.vlan", sec);
			int nt = np >= 0 && np < (int)sizeof(dvpath)
				? snprintf(dvtmp, sizeof(dvtmp), "%s.tmp", dvpath) : -1;
			if (np < 0 || np >= (int)sizeof(dvpath) || nt < 0 || nt >= (int)sizeof(dvtmp)) {
				fprintf(stderr, "multi profile %s dynamic vlan path too long\n", sec);
			} else {
				int fd = open(dvtmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
				FILE *fdv = fd >= 0 ? fdopen(fd, "w") : NULL;
				if (fd >= 0 && !fdv)
					close(fd);
				if (fdv) {
					size_t dlen = json_object_array_length(dv_arr);
					int ndv = 0;
					char pfx[3] = "w2";
					if (ifname[0] == 'w' &&
					    (ifname[1] == '2' || ifname[1] == '5' || ifname[1] == '6')) {
						pfx[0] = ifname[0];
						pfx[1] = ifname[1];
						pfx[2] = 0;
					}
					for (size_t k = 0; k < dlen; k++) {
						json_object *vo = json_object_array_get_idx(dv_arr, k);
						if (!vo || json_object_get_type(vo) != json_type_int)
							continue;
						int vid = json_object_get_int(vo);
						if (vid < 1 || vid > 4094)
							continue;
						char vkey[16];
						snprintf(vkey, sizeof(vkey), "%d", vid);
						json_object *vobj = NULL;
						const char *vtm = NULL;
						if (json_object_object_get_ex(vlans_obj, vkey, &vobj) && vobj)
							vtm = canonical_tunnel_mode(json_get_string(vobj, "tunnel_mode"));
						if (!vtm || !*vtm)
							vtm = tm;
						if (!vtm || !*vtm || !safe_value(vtm))
							continue;
						char seed[160];
						int ns = snprintf(seed, sizeof(seed), "%s:%s:%d", sec, ifname, vid);
						if (ns < 0 || ns >= (int)sizeof(seed))
							continue;
						unsigned int h = (unsigned int)(fnv1a(seed) & 0x0fffffff);
						char dvif[IFNAMSIZ];
						snprintf(dvif, sizeof(dvif), "%sd%d_%07x", pfx, vid, h);
						if (strlen(dvif) >= IFNAMSIZ || !safe_ifaces(dvif))
							continue;
						if (fprintf(fdv, "%d %s\n", vid, dvif) < 0)
							break;
						ndv++;
					}
					bool ok = !ferror(fdv);
					if (fclose(fdv) != 0)
						ok = false;
					if (ok && ndv > 0) {
						if (rename(dvtmp, dvpath) != 0) {
							unlink(dvtmp);
							ok = false;
						}
					} else {
						unlink(dvtmp);
						if (ok)
							unlink(dvpath);
					}
					if (!ok) {
						fprintf(stderr, "multi profile %s dynamic vlan file write failed\n", sec);
					} else if (ndv > 0) {
						int nc = fmt_buf(cmd, sizeof(cmd),
							"uci set wireless.%s.dynamic_vlan='1'; "
							"uci set wireless.%s.vlan_naming='1'; "
							"uci set wireless.%s.vlan_no_bridge='1'; "
							"uci set wireless.%s.vlan_file='%s'",
							sec, sec, sec, sec, dvpath);
						if (nc < 0 || nc >= (int)sizeof(cmd) || system(cmd) != 0) {
							fprintf(stderr, "multi profile %s dynamic vlan apply failed\n", sec);
						} else if (fb) {
							/* Publish the AP_VLAN interfaces only after the vlan_file
							 * is installed so tunnel-setup never waits on a
							 * non-existent netdev. */
							for (size_t k = 0; k < dlen; k++) {
								json_object *vo = json_object_array_get_idx(dv_arr, k);
								if (!vo || json_object_get_type(vo) != json_type_int)
									continue;
								int vid = json_object_get_int(vo);
								if (vid < 1 || vid > 4094)
									continue;
								char vkey[16];
								snprintf(vkey, sizeof(vkey), "%d", vid);
								json_object *vobj = NULL;
								const char *vtm = NULL;
								if (json_object_object_get_ex(vlans_obj, vkey, &vobj) && vobj)
									vtm = canonical_tunnel_mode(json_get_string(vobj, "tunnel_mode"));
								if (!vtm || !*vtm)
									vtm = tm;
								if (!vtm || !*vtm || !safe_value(vtm))
									continue;
								char seed[160];
								int ns = snprintf(seed, sizeof(seed), "%s:%s:%d", sec, ifname, vid);
								if (ns < 0 || ns >= (int)sizeof(seed))
									continue;
								unsigned int h = (unsigned int)(fnv1a(seed) & 0x0fffffff);
								char dvif[IFNAMSIZ];
								snprintf(dvif, sizeof(dvif), "%sd%d_%07x", pfx, vid, h);
								if (strlen(dvif) >= IFNAMSIZ || !safe_ifaces(dvif))
									continue;
								fprintf(fb, "%s %d %s %s 0\n", dvif, vid, vtm, sec);
								bool seen_dv = false;
								for (int wi = 0; wi < ndvif_wait; wi++) {
									if (!strcmp(dvif_wait[wi], dvif)) {
										seen_dv = true;
										break;
									}
								}
								if (!seen_dv &&
								    ndvif_wait < (int)(sizeof(dvif_wait) / sizeof(dvif_wait[0]))) {
									copy_str(dvif_wait[ndvif_wait], sizeof(dvif_wait[ndvif_wait]), dvif);
									ndvif_wait++;
								} else if (!seen_dv) {
									fprintf(stderr, "dynamic vlan wait table full; %s not waited\n", dvif);
								}
							}
						}
					}
				}
			}
		}
		/* Private PSKs: WPA2-PSK uses hostapd wpa_psk_file, WPA3-SAE
		 * uses sae_password_file. Files are written atomically and only
		 * reference paths on the persistent /etc/wavetail mount so a
		 * wifi reconf always reads the same entries. */
		json_object *pp_arr = NULL;
		bool have_pp = json_object_object_get_ex(pf, "private_psks", &pp_arr) &&
			       pp_arr && json_object_get_type(pp_arr) == json_type_array;
		char psk_path[160], sae_path[160];
		psk_path[0] = 0;
		sae_path[0] = 0;
		bool have_psk_file = false, have_sae_file = false;
		if (have_pp && !controller_handshake && enc_is_psk(enc)) {
			have_psk_file = write_private_psk_file(sec, "psk", pp_arr, false,
							       false, NULL, psk_path,
							       sizeof(psk_path));
		}
		if (have_pp && !controller_handshake && enc_is_sae(enc)) {
			have_sae_file = write_private_psk_file(sec, "sae", pp_arr, true,
							       false, key, sae_path,
							       sizeof(sae_path));
		}
		char stale_psk[160], stale_sae[160];
		if (!have_psk_file) {
			snprintf(stale_psk, sizeof(stale_psk), "/etc/wavetail/psk-%s.conf", sec);
			unlink(stale_psk);
		}
		if (!have_sae_file) {
			snprintf(stale_sae, sizeof(stale_sae), "/etc/wavetail/sae-%s.conf", sec);
			unlink(stale_sae);
		}
		fmt_buf(cmd, sizeof(cmd),
			"for opt in wpa_psk_file sae_password_file sae_track_password; do "
			"uci -q delete wireless.%s.$opt; done", sec);
		(void)system(cmd);
		if (have_psk_file) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.wpa_psk_file='%s'", sec, psk_path);
			if (system(cmd) != 0)
				fprintf(stderr, "multi profile %s wpa_psk_file apply failed\n", sec);
		}
		if (have_sae_file) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.sae_password_file='%s' && "
				"uci set wireless.%s.sae_track_password='64'",
				sec, sae_path, sec);
			if (system(cmd) != 0)
				fprintf(stderr, "multi profile %s sae_password_file apply failed\n", sec);
		}
		bool enabled = json_get_bool_or(pf, "enabled", true);
		const char *uci_enc = uci_encryption_for(enc);
		const char *uci_key = key;
		if (controller_handshake && (enc_is_psk(enc) || enc_is_sae(enc)))
			uci_key = "";
		fmt_buf(cmd, sizeof(cmd),
			"uci -q get wireless.%s >/dev/null 2>&1 || uci set wireless.%s=wifi-iface; "
			"uci set wireless.%s.device='%s'; uci set wireless.%s.mode='ap'; "
			"uci set wireless.%s.ifname='%s'; uci set wireless.%s.ssid='%s'; "
			"uci set wireless.%s.encryption='%s'; uci set wireless.%s.key='%s'; "
			"uci set wireless.%s.disabled='%s'; uci -q delete wireless.%s.network 2>/dev/null; "
			"uci -q delete wireless.%s.macaddr 2>/dev/null || true",
			sec, sec, sec, device, sec, sec, ifname, sec, ssid, sec, uci_enc, sec, uci_key,
			sec, enabled ? "0" : "1", sec, sec);
		if (system(cmd) != 0) {
			fprintf(stderr, "multi profile %s apply failed\n", sec);
		}
		/* Advertise 802.11k RRM and 802.11v BSS transition on every
		 * managed BSS so clients send RM capabilities and neighbor /
		 * beacon reports work. */
		fmt_buf(cmd, sizeof(cmd),
			"uci set wireless.%s.ieee80211k='1' && "
			"uci set wireless.%s.bss_transition='1'",
			sec, sec);
		if (system(cmd) != 0)
			fprintf(stderr, "multi profile %s rrm apply failed\n", sec);
		if (ftm_responder) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.ftm_responder='1'", sec);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.ftm_responder", sec);
		}
		(void)system(cmd);
		apply_profile_dtim(sec, pf);
		if (owe_transition_ifname && *owe_transition_ifname &&
		    safe_ifaces(owe_transition_ifname)) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.owe_transition_ifname='%s'",
				sec, owe_transition_ifname);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.owe_transition_ifname", sec);
		}
		(void)system(cmd);
		if (hidden_ssid) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.ignore_broadcast_ssid='1'", sec);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.ignore_broadcast_ssid", sec);
		}
		(void)system(cmd);
		if (enc_is_owe(enc)) {
			/* Restrict OWE to group 19 (32-byte PMK) so the controller
			 * can verify M2/M3 and derive the same PTK for keyed BSSes. */
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.owe_groups='19'", sec);
			if (system(cmd) != 0)
				fprintf(stderr, "multi profile %s owe_groups apply failed\n", sec);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.owe_groups", sec);
			(void)system(cmd);
		}
		const char *pairwise = pairwise_for_encryption(enc);
		if (pairwise) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.wpa_pairwise='%s'", sec, pairwise);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.wpa_pairwise", sec);
		}
		if (system(cmd) != 0)
			fprintf(stderr, "multi profile %s pairwise apply failed\n", sec);
		/* wavetail controller-handshake BSS: the central controller is the
		 * authenticator (patched hostapd skips its own 4WH; the agent
		 * authorizes stations on the controller's behalf). */
		if (controller_handshake) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.wavetail_controller_handshake='1'", sec);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.wavetail_controller_handshake", sec);
		}
		(void)system(cmd);
		if (splitmac) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.wavetail_splitmac='1'", sec);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.wavetail_splitmac", sec);
		}
		(void)system(cmd);
		/* OKC/FT PMKSA cache: non-keyed OKC uses hostapd's own PMKSA
		 * cache, and non-split-MAC FT preloads XXKey PMKSA entries via
		 * PMKSA_ADD (hostapd rejects PMKSA_ADD when caching is disabled). */
		if (ft || (okc && !controller_handshake) || enc_is_owe(enc)) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.auth_cache='1'", sec);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.auth_cache", sec);
		}
		(void)system(cmd);
		/* 802.11r FT is enabled on every managed BSS.  The controller is
		 * the key distributor: it pre-installs per-target PMKSA entries
		 * and hostapd derives PMK-R1 locally from them.  No AP-side RRB
		 * peer lists or ft_key material are configured (ft_rrb=0 tells
		 * wifi-scripts not to synthesize RRB defaults). */
		const char *ft_iface = json_get_string(pf, "ft_iface");
		fmt_buf(cmd, sizeof(cmd),
			"uci set wireless.%s.ieee80211r='1' && "
			"uci set wireless.%s.ft_psk_generate_local='0' && "
			"uci set wireless.%s.ft_over_ds='0' && "
			"uci set wireless.%s.ft_rrb='0' && "
			"uci -q delete wireless.%s.ft_key; "
			"uci -q delete wireless.%s.r0kh; "
			"uci -q delete wireless.%s.r1kh; "
			"uci -q delete wireless.%s.r1_key_holder; "
			"uci -q delete wireless.%s.pmk_r1_push",
			sec, sec, sec, sec, sec, sec, sec, sec, sec);
		(void)system(cmd);
		if (ft_md && safe_ft_token(ft_md) && ft_r0 && safe_ft_token(ft_r0) &&
		    ft_iface && safe_ft_token(ft_iface)) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.mobility_domain='%s' && "
				"uci set wireless.%s.ft_iface='%s' && "
				"uci set wireless.%s.nasid='%s'",
				sec, ft_md, sec, ft_iface, sec, ft_r0);
			(void)system(cmd);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.mobility_domain; "
				"uci -q delete wireless.%s.ft_iface; "
				"uci -q delete wireless.%s.nasid", sec, sec, sec);
			(void)system(cmd);
		}
		/* Always disable DGAF: hostapd issues a random per-STA GTK/IGTK
		 * (disable_gtk) and no downstream group-addressed forwarding is
		 * needed. Keep hs20 unset (no ANQP/HS20 IE) and keep hostapd
		 * proxy_arp/NA conversion off: local breakout uses the agent proxy
		 * for exact-copy per-client RA + DHCPv4 broadcast-reply relay. */
		if (tm && !strcmp(tm, "local-breakout")) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.network='lan'; "
				"uci -q delete wireless.%s.proxy_arp; "
				"uci -q delete wireless.%s.na_mcast_to_ucast; "
				"uci -q delete wireless.%s.hs20; "
				"uci set wireless.%s.disable_dgaf='1'",
				sec, sec, sec, sec, sec);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.network; "
				"uci -q delete wireless.%s.proxy_arp; "
				"uci -q delete wireless.%s.na_mcast_to_ucast; "
				"uci -q delete wireless.%s.hs20; "
				"uci set wireless.%s.disable_dgaf='1'",
				sec, sec, sec, sec, sec);
		}
		(void)system(cmd);
		/* Client isolation is an explicit profile property, independent
		 * of tunnel mode: off unless requested. */
		if (client_isolation) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.isolate='1'", sec);
		} else {
			fmt_buf(cmd, sizeof(cmd),
				"uci -q delete wireless.%s.isolate", sec);
		}
		(void)system(cmd);
		if (country && *country && safe_value(country)) {
			fmt_buf(cmd, sizeof(cmd),
				"uci set wireless.%s.country='%s'",
				device, country);
			(void)system(cmd);
			char reg[64];
			snprintf(reg, sizeof(reg), "iw reg set %s 2>/dev/null", country);
			(void)system(reg);
		}
	}
	if (fb) fclose(fb);
	if (fs) fclose(fs);

	/* Delete any wifi-iface sections that are no longer desired. A section
	 * left behind is dead config that accumulates on every rename (the
	 * section name follows the controller's ifname), so remove it instead
	 * of disabling: wifi-scripts skips disabled ifaces anyway, and a
	 * disable-only GC grows /etc/config/wireless forever. Sections are
	 * only ever created by this loop (from desired state), so anything
	 * not in the desired set was never operator-authored. */
	(void)system("for sec in $(uci show wireless 2>/dev/null | sed -n 's/^wireless\\.\\([^=]*\\)=wifi-iface$/\\1/p'); do "
		     "grep -qx \"$sec\" /etc/wavetail/bss.sections || { uci -q delete wireless.$sec; }; done");
	/* Apply radio-level htmode/dtim from the first profile per device. */
	for (size_t i = 0; i < n; i++) {
		json_object *pf = json_object_array_get_idx(profiles_arr, i);
		if (!pf || json_object_get_type(pf) != json_type_object) continue;
		const char *device = json_get_string(pf, "device");
		if (device && safe_ifaces(device)) apply_radio_opts(device, pf);
	}
	/* hostapd opens its 802.11r RRB socket on ft_iface (br100) during
	 * wifi reconf; create the client bridge before reconf, then
	 * tunnel-setup multi reconciles its tunnel/VLAN ports below. */
	(void)system("ip link show br100 >/dev/null 2>&1 || "
		     "{ ip link add br100 type bridge && ip link set br100 up; }");
	if (!wait_bss_ifaces_present(gre_ifnames, ngre, keyed_ifnames, nkeyed, 60000))
		fprintf(stderr, "WARN: pre-reconf BSS wait timed out; vdev crypto flags may be stale until next reconf\n");
	(void)write_bss_params_if_present(gre_ifnames, ngre);
	struct timespec reconf_start;
	clock_gettime(CLOCK_REALTIME, &reconf_start);
	if (run_command_async("uci commit wireless && ubus call network reload && ubus call network.wireless reconf", 60000) != 0) {
		fprintf(stderr, "multi wifi reload failed\n");
		return -1;
	}
	/* The apply reloads hostapd objects while this event loop keeps
	 * running; queued ubus.object.add events can still be lost or delayed.
	 * Reset and rescan explicitly so every new BSS object is subscribed
	 * before associations arrive. */
	g_hostapd_subs_n = 0;
	hostapd_sub_rescan();
	policy_on_iface_reconf();
	/* hostapd restarts on wifi reconf and loses all PMKSA cache entries. */
	g_pmksa_applied_n = 0;
	g_ondemand_pmksa_n = 0;
	g_ondemand_pending_n = 0;
	/* wifi reconf is asynchronous and ath12k creates BSS netdevs over tens
	 * of seconds.  Wait for the freshly generated hostapd configs (mtime >=
	 * reconf_start) and for every BSS netdev MAC to match the BSSID hostapd
	 * is configured to program; otherwise stale netdevs from the previous
	 * generation or the temporary 00:03:7f address are read into the raw
	 * and keyed BSSID module parameters. */
	bool all_ready = false;
	/* hostapd's reconf disables/removes the old BSS netdevs asynchronously
	 * after first enabling the new configs, so a single all-present poll
	 * can catch the old generation just before it disappears. Require the
	 * complete set to stay present and MAC-matched for a quiescent window
	 * before reading MACs into the raw/keyed module parameters. */
	int stable_polls = 0;
	const int stable_needed = 15; /* 3s at 200ms polls */
	for (int t = 0; t < 600; t++) {
		bool all = true;
		struct hostapd_bss_map hmap[64];
		int hmap_n = load_hostapd_bssids(hmap, 64, &reconf_start);
		for (int j = 0; j < nwait; j++) {
			char path[128], mac[32], expected[18];
			snprintf(path, sizeof(path), "/sys/class/net/%.15s/address", wait_ifnames[j]);
			FILE *mf = fopen(path, "r");
			if (!mf) { all = false; break; }
			if (!fgets(mac, sizeof(mac), mf)) { fclose(mf); all = false; break; }
			fclose(mf);
			char *nl = strchr(mac, '\n');
			if (nl)
				*nl = 0;
			if (hmap_n == 0 ||
			    !hostapd_bssid_for(hmap, hmap_n, wait_ifnames[j],
					       expected, sizeof(expected)) ||
			    strcasecmp(mac, expected) != 0) {
				all = false;
				break;
			}
		}
		for (int j = 0; all && j < ndvif_wait; j++) {
			char path[128];
			snprintf(path, sizeof(path), "/sys/class/net/%.15s/address", dvif_wait[j]);
			if (access(path, R_OK) != 0) { all = false; break; }
		}
		if (all) {
			stable_polls++;
			if (stable_polls >= stable_needed) {
				all_ready = true;
				break;
			}
		} else {
			stable_polls = 0;
		}
		agent_wait_ms(200);
	}
	if (!all_ready)
		fprintf(stderr, "ERROR: BSS MAC wait timed out; raw/keyed BSSID lists may be incomplete\n");
	/* Subscribe to any hostapd objects that appeared during the wait
	 * (IDs already subscribed above are skipped). */
	hostapd_sub_rescan();
	write_bss_identity(profiles_arr);
	/* fw4 resolves flowtable devices at load time; BSS netdevs created
	 * after boot (custom mt76 modules loaded late) must be in the flowtable.
	 * Give netifd/ubus a moment to register the new devices first. */
	agent_wait_ms(1000);
	(void)system("/etc/init.d/firewall reload 2>/dev/null");
	g_ft_n = 0;
	for (int j = 0; j < nft; j++) {
		if (g_ft_n < (int)(sizeof(g_ft_ifnames) / sizeof(g_ft_ifnames[0]))) {
			copy_str(g_ft_ifnames[g_ft_n], sizeof(g_ft_ifnames[g_ft_n]),
				 ft_ifnames[j]);
			g_ft_n++;
		}
	}
	g_sae_n = 0;
	for (int j = 0; j < nsae; j++) {
		if (g_sae_n < (int)(sizeof(g_sae_ifnames) / sizeof(g_sae_ifnames[0]))) {
			copy_str(g_sae_ifnames[g_sae_n], sizeof(g_sae_ifnames[g_sae_n]),
				 sae_ifnames[j]);
			g_sae_n++;
		}
	}
	g_pmksa_n = 0;
	for (int j = 0; j < npmksa; j++) {
		if (g_pmksa_n < (int)(sizeof(g_pmksa_ifnames) / sizeof(g_pmksa_ifnames[0]))) {
			copy_str(g_pmksa_ifnames[g_pmksa_n], sizeof(g_pmksa_ifnames[g_pmksa_n]),
				 pmksa_ifnames[j]);
			g_pmksa_n++;
		}
	}
	/* 48 MACs max (32 GRE + 16 keyed) * 18 chars = 864 — size for the
	 * worst case so the strncat chains cannot overflow. */
	char raw[2048] = "";
	for (int j = 0; j < ngre; j++) {
		char mac[32];
		if (read_iface_mac(gre_ifnames[j], mac, sizeof(mac)) == 0) {
			if (raw[0]) strncat(raw, ",", sizeof(raw) - strlen(raw) - 1);
			strncat(raw, mac, sizeof(raw) - strlen(raw) - 1);
		}
	}
	/* The driver keyed list is the split-MAC set (same as raw); the static
	 * MAC→ifname map covers every controller-handshake BSS for authorize. */
	char keyed[2048];
	copy_str(keyed, sizeof(keyed), raw);
	g_keyed_n = 0;
	for (int j = 0; j < nkeyed; j++) {
		char mac[32];
		if (read_iface_mac(keyed_ifnames[j], mac, sizeof(mac)) == 0) {
			/* Validate syntax before the MAC reaches a command line
			 * (defense in depth: read_iface_mac output is kernel-
			 * generated, but never trust blindly). */
			unsigned int m[6];
			char extra[2];
			if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
				   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6) {
				fprintf(stderr, "ERROR: malformed BSS MAC '%s' skipped\n", mac);
			} else if (g_keyed_n < (int)(sizeof(g_keyed_map) / sizeof(g_keyed_map[0]))) {
				copy_str(g_keyed_map[g_keyed_n].mac,
					 sizeof(g_keyed_map[g_keyed_n].mac), mac);
				copy_str(g_keyed_map[g_keyed_n].ifname,
					 sizeof(g_keyed_map[g_keyed_n].ifname),
					 keyed_ifnames[j]);
				/* Find this ifname's splitmac bit from the desired set. */
				bool is_split = false;
				for (size_t pi = 0; pi < n; pi++) {
					json_object *pp = json_object_array_get_idx(profiles_arr, pi);
					const char *pn = pp ? json_get_string(pp, "ifname") : NULL;
					if (pn && !strcmp(pn, keyed_ifnames[j])) {
						const char *ptm = canonical_tunnel_mode(json_get_string(pp, "tunnel_mode"));
						is_split = ptm && !strcmp(ptm, "gre-raw-crypted");
						break;
					}
				}
				g_keyed_map[g_keyed_n].splitmac = is_split;
				g_keyed_n++;
			}
		}
	}
	g_bss_map_ready = all_ready;
	if (all_ready)
		eapol_drop_keyed_monitors();
	static const char *const raw_param_paths[] = {
		"/sys/module/mt76/parameters/wavetail_raw_bssids",
		"/sys/module/ath12k/parameters/wavetail_raw_bssids",
		"/sys/module/ath12k_wifi7/parameters/wavetail_raw_bssids",
	};
	static const char *const keyed_param_paths[] = {
		"/sys/module/mt76/parameters/wavetail_keyed_bssids",
		"/sys/module/ath12k/parameters/wavetail_keyed_bssids",
		"/sys/module/ath12k_wifi7/parameters/wavetail_keyed_bssids",
	};
	FILE *fr = open_wavetail_param(raw_param_paths,
				       sizeof(raw_param_paths) / sizeof(raw_param_paths[0]));
	if (fr) {
		if (fputs(raw, fr) == EOF || fputc('\n', fr) == EOF || fclose(fr) != 0)
			fprintf(stderr, "ERROR: wavetail_raw_bssids param write rejected (%s) - raw split-MAC path stale\n", raw);
	} else {
		fprintf(stderr, "ERROR: cannot open wavetail_raw_bssids param\n");
	}
	fr = open_wavetail_param(keyed_param_paths,
				 sizeof(keyed_param_paths) / sizeof(keyed_param_paths[0]));
	if (fr) {
		if (fputs(keyed, fr) == EOF || fputc('\n', fr) == EOF || fclose(fr) != 0)
			fprintf(stderr, "ERROR: wavetail_keyed_bssids param write rejected (%s) - keyed BSSes stay shadow-mode\n", keyed);
	} else {
		fprintf(stderr, "ERROR: cannot open wavetail_keyed_bssids param (keyed hostapd patch/driver missing?)\n");
	}
	post_keyed_and_bss_lists();
	fprintf(stderr, "multi profile applied: %d BSS, raw_bssids=%s keyed=%s\n",
		ndes, raw, keyed);
	return 0;
}

/* Hash only the profile/configuration portion of desired state. Volatile
 * per-client sections (authorize actions and OKC/FT PMKSA entries) are
 * consumed on every poll without triggering a wifi reconf. */
static uint64_t desired_profile_hash(const char *body)
{
	json_object *root = json_tokener_parse(body);
	if (!root)
		return fnv1a(body);
	json_object *copy = json_object_new_object();
	if (!copy) {
		json_object_put(root);
		return fnv1a(body);
	}
	json_object_object_foreach(root, key, val) {
		/* Volatile per-poll sections: applied on every poll without
		 * reconfiguring wifi (a wifi reconf disconnects all clients). */
		if (!strcmp(key, "authorize") || !strcmp(key, "pmksa") ||
		    !strcmp(key, "blacklist") || !strcmp(key, "client_actions") ||
		    !strcmp(key, "neighbors") || !strcmp(key, "btm") ||
		    !strcmp(key, "loc_req") || !strcmp(key, "controller_uplinks") ||
		    !strcmp(key, "sounding") ||
		    !strcmp(key, "probe_vlans") || !strcmp(key, "probe_domain") ||
		    !strcmp(key, "beacon_snr_dbm") ||
		    !strcmp(key, "beacon_interval_s") ||
		    !strcmp(key, "beacon_all_clients") ||
		    !strcmp(key, "mdns_whitelist_active") || !strcmp(key, "mdns_devices") ||
		    !strcmp(key, "acl_nft"))
			continue;
		json_object_object_add(copy, key, json_object_get(val));
	}
	const char *s = json_object_to_json_string(copy);
	uint64_t h = s ? fnv1a(s) : fnv1a(body);
	json_object_put(copy);
	json_object_put(root);
	return h;
}

static bool read_text_file(const char *path, char *out, size_t outlen)
{
	if (!path || !out || outlen == 0)
		return false;
	FILE *f = fopen(path, "r");
	if (!f)
		return false;
	if (!fgets(out, (int)outlen, f)) {
		fclose(f);
		return false;
	}
	fclose(f);
	char *nl = strchr(out, '\n');
	if (nl)
		*nl = 0;
	char *cr = strchr(out, '\r');
	if (cr)
		*cr = 0;
	return true;
}

static bool read_param_first(const char *const *paths, size_t n,
			     char *out, size_t outlen)
{
	for (size_t i = 0; i < n; i++) {
		if (!read_text_file(paths[i], out, outlen))
			continue;
		char *t = trim(out);
		if (t != out)
			memmove(out, t, strlen(t) + 1);
		return true;
	}
	return false;
}

/* Persist the applied profile hash so an unchanged agent restart can skip
 * the disruptive wireless apply; boot still forces apply because the driver
 * raw/keyed BSSID params are empty. */
static uint64_t read_profile_hash(void)
{
	char buf[32];
	if (!read_text_file("/etc/wavetail/profile.hash", buf, sizeof(buf)))
		return 0;
	return strtoull(buf, NULL, 16);
}

static void write_profile_hash(uint64_t h)
{
	FILE *f = fopen("/etc/wavetail/profile.hash", "w");
	if (!f)
		return;
	fprintf(f, "%016llx\n", (unsigned long long)h);
	fclose(f);
}

/* True when the running BSSes and the driver raw/keyed lists already match
 * the previously applied profile generation. This lets an unchanged agent
 * restart skip the disruptive wireless apply; on boot the driver params are
 * empty, so the check fails and the first apply still seeds them. */
static bool profile_runtime_matches(void)
{
	FILE *f = fopen("/etc/wavetail/bss.runtime", "r");
	if (!f)
		return false;
	char raw[2048] = "";
	char keyed[2048] = "";
	char line[512];
	bool any = false;
	while (fgets(line, sizeof(line), f)) {
		char ifname[64], tm[64], sec[128];
		int vlan, splitmac, ctrl_hs;
		if (sscanf(line, "%63s %d %63s %127s %d %d",
			   ifname, &vlan, tm, sec, &splitmac, &ctrl_hs) != 6)
			continue;
		if (!ifname[0] || !tm[0])
			continue;
		char path[128], mac[32];
		snprintf(path, sizeof(path), "/sys/class/net/%.15s/address", ifname);
		if (!read_text_file(path, mac, sizeof(mac)))
			return false;
		if (strlen(mac) != 17)
			return false;
		if (!strcmp(tm, "gre-raw-crypted")) {
			if (raw[0])
				strncat(raw, ",", sizeof(raw) - strlen(raw) - 1);
			strncat(raw, mac, sizeof(raw) - strlen(raw) - 1);
			if (keyed[0])
				strncat(keyed, ",", sizeof(keyed) - strlen(keyed) - 1);
			strncat(keyed, mac, sizeof(keyed) - strlen(keyed) - 1);
			any = true;
		}
		(void)ctrl_hs;
	}
	fclose(f);
	if (!any)
		return false;
	static const char *const raw_paths[] = {
		"/sys/module/ath12k/parameters/wavetail_raw_bssids",
		"/sys/module/mt76/parameters/wavetail_raw_bssids",
		"/sys/module/ath12k_wifi7/parameters/wavetail_raw_bssids",
	};
	static const char *const keyed_paths[] = {
		"/sys/module/ath12k/parameters/wavetail_keyed_bssids",
		"/sys/module/mt76/parameters/wavetail_keyed_bssids",
		"/sys/module/ath12k_wifi7/parameters/wavetail_keyed_bssids",
	};
	char actual_raw[2048] = "", actual_keyed[2048] = "";
	if (!read_param_first(raw_paths, sizeof(raw_paths) / sizeof(raw_paths[0]),
			      actual_raw, sizeof(actual_raw)) ||
	    !read_param_first(keyed_paths, sizeof(keyed_paths) / sizeof(keyed_paths[0]),
			      actual_keyed, sizeof(actual_keyed)))
		return false;
	return !strcmp(raw, actual_raw) && !strcmp(keyed, actual_keyed);
}

/* Fleet-managed 11k beacon-report policy: applied from the desired state on
 * every poll (see beacon_policy.h); agent.conf values remain the fallback. */
static void apply_desired_beacon_policy(json_object *root)
{
	beacon_policy_apply_json(root,
				 &g_cfg.low_snr_threshold_dbm,
				 &g_cfg.interval_s,
				 &g_cfg.all_clients);
}

/* ---- 11k neighbor reports (controller-computed) ----
 * The desired state carries {"neighbors":{ifname:[{bssid,ssid,
 * neighbor_report},...]}} where neighbor_report is the prebuilt Neighbor
 * Report element body (hex). Push each list into hostapd's neighbor DB via
 * rrm_nr_set (which replaces the whole DB for that BSS — idempotent full
 * sync; the wire element inside the list keeps hostapd's positional
 * layout). Per-iface content hashes keep the common no-change poll a
 * no-op. */

static struct { char ifname[64]; uint64_t hash; uint32_t obj_id; } g_neighbor_db_applied[MAX_IFACES];
static int g_neighbor_db_applied_n;

static bool ssid_ubus_safe(const char *s)
{
	if (!s || !*s || strlen(s) > 32)
		return false;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c < 0x20 || c == '"' || c == '\\' || c == '\'')
			return false;
	}
	return true;
}


static void apply_desired_neighbors(json_object *root)
{
	json_object *neighbors;
	if (!root ||
	    !json_object_object_get_ex(root, "neighbors", &neighbors) ||
	    json_object_get_type(neighbors) != json_type_object)
		return;
	ensure_policy_ifaces();
	bool keep[MAX_IFACES] = {0};
	json_object_object_foreach(neighbors, ifname, arr) {
		if (!safe_ft_token(ifname) ||
		    json_object_get_type(arr) != json_type_array)
			continue;
		uint32_t obj_id = 0;
		bool have_iface = false;
		for (int gi = 0; gi < g_iface_count; gi++) {
			if (!strcmp(g_ifaces[gi].name, ifname)) {
				obj_id = g_ifaces[gi].id;
				have_iface = true;
				break;
			}
		}
		if (!have_iface)
			continue; /* hostapd object not discovered yet; retry */
		const char *js = json_object_to_json_string(arr);
		uint64_t h = js ? fnv1a(js) : 0;
		int slot = -1;
		for (int j = 0; j < g_neighbor_db_applied_n; j++) {
			if (!strcmp(g_neighbor_db_applied[j].ifname, ifname)) {
				slot = j;
				break;
			}
		}
		if (slot >= 0 && g_neighbor_db_applied[slot].hash == h &&
		    g_neighbor_db_applied[slot].obj_id == obj_id) {
			keep[slot] = true;
			continue;
		}
		char list[4096];
		int off = snprintf(list, sizeof(list), "{\"list\":[");
		size_t n = json_object_array_length(arr);
		int count = 0;
		for (size_t k = 0; k < n && off < (int)sizeof(list) - 64; k++) {
			json_object *e = json_object_array_get_idx(arr, k);
			const char *bssid = json_get_string(e, "bssid");
			const char *ssid = json_get_string(e, "ssid");
			const char *report = json_get_string(e, "neighbor_report");
			unsigned int m[6];
			char extra[2];
			if (!bssid || !ssid || !report ||
			    sscanf(bssid, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
				   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5],
				   extra) != 6 ||
			    m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
			    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
				continue;
			if (!ssid_ubus_safe(ssid) || !steer_neighbor_report_ok(report))
				continue;
			int w = snprintf(list + off, sizeof(list) - (size_t)off,
					 "%s[\"%02x:%02x:%02x:%02x:%02x:%02x\",\"%s\",\"%s\"]",
					 count ? "," : "",
					 m[0], m[1], m[2], m[3], m[4], m[5],
					 ssid, report);
			if (w <= 0 || w >= (int)sizeof(list) - off)
				break;
			off += w;
			count++;
		}
		if (count <= 0 || off >= (int)sizeof(list) - 8)
			continue;
		off += snprintf(list + off, sizeof(list) - (size_t)off, "]}");
		char cmd[4600];
		fmt_buf(cmd, sizeof(cmd),
			 "ubus call hostapd.%s rrm_nr_set '%s' 2>/dev/null",
			 ifname, list);
		int rc = system(cmd);
		if (rc == 0) {
			if (slot < 0 && g_neighbor_db_applied_n < MAX_IFACES)
				slot = g_neighbor_db_applied_n++;
			if (slot >= 0) {
				snprintf(g_neighbor_db_applied[slot].ifname,
					 sizeof(g_neighbor_db_applied[slot].ifname), "%s", ifname);
				g_neighbor_db_applied[slot].hash = h;
				g_neighbor_db_applied[slot].obj_id = obj_id;
			}
			fprintf(stderr, "neighbor db %s: %d entries\n", ifname, count);
		} else {
			fprintf(stderr, "neighbor db %s: rrm_nr_set failed rc=%d\n",
				ifname, rc);
		}
	}
	/* Ifaces that vanished from desired keep their last DB until the
	 * next full apply; harmless (entries expire with the profile). */
	(void)keep;
}

/* Whether the phy behind an interface advertises FTM/NGP responder support.
 * Cached by interface name: phy capability is static for the life of the
 * hardware, and the inventory path runs on every poll tick. */
static bool iface_ftm_responder(const char *iface)
{
	static struct { char iface[64]; bool supported; } cache[MAX_IFACES];
	static int cache_n;
	if (!iface || !safe_ft_token(iface))
		return false;
	for (int i = 0; i < cache_n; i++) {
		if (!strcmp(cache[i].iface, iface))
			return cache[i].supported;
	}
	char path[160], link[256], phy[64];
	snprintf(path, sizeof(path), "/sys/class/net/%.15s/phy80211", iface);
	ssize_t ln = readlink(path, link, sizeof(link) - 1);
	bool supported = false;
	if (ln > 0) {
		link[ln] = '\0';
		const char *base = strrchr(link, '/');
		base = base ? base + 1 : link;
		if (strncmp(base, "phy", 3) == 0 && safe_ft_token(base)) {
			copy_str(phy, sizeof(phy), base);
			char cmd[128];
			snprintf(cmd, sizeof(cmd), "iw phy %s info 2>/dev/null", phy);
			FILE *p = popen(cmd, "r");
			if (p) {
				char line[512];
				while (fgets(line, sizeof(line), p)) {
					if (strstr(line, "ENABLE_FTM_RESPONDER")) {
						supported = true;
						break;
					}
				}
				pclose(p);
			}
		}
	}
	if (cache_n < (int)(sizeof(cache) / sizeof(cache[0]))) {
		copy_str(cache[cache_n].iface, sizeof(cache[cache_n].iface), iface);
		cache[cache_n].supported = supported;
		cache_n++;
	}
	return supported;
}

/* Report our full BSS inventory (ifname/BSSID/SSID/op-class/channel) so the
 * controller can compute 11k neighbor reports. Change-detected: hosted
 * ifaces only change on profile/radio applies. */
static void maybe_report_bss_inventory(void)
{
	if (!g_cfg.controller_count || !g_iface_count)
		return;
	wavetail_BssInventoryList msg = wavetail_BssInventoryList_init_zero;
	uint64_t h = 1469598103934665603ULL;
	for (int i = 0; i < g_iface_count &&
	     msg.entries_count < (pb_size_t)(sizeof(msg.entries) / sizeof(msg.entries[0])); i++) {
		const struct iface_entry *e = &g_ifaces[i];
		if (!e->bssid[0] || !e->ssid[0])
			continue; /* status not polled yet */
		unsigned int m[6];
		char extra[2];
		if (sscanf(e->bssid, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
			   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6)
			continue;
		if (!safe_ft_token(e->name) || !ssid_ubus_safe(e->ssid))
			continue;
		wavetail_BssInventoryEntry *out = &msg.entries[msg.entries_count++];
		copy_str(out->ifname, sizeof(out->ifname), e->name);
		snprintf(out->bssid, sizeof(out->bssid),
			 "%02x:%02x:%02x:%02x:%02x:%02x",
			 m[0], m[1], m[2], m[3], m[4], m[5]);
		copy_str(out->ssid, sizeof(out->ssid), e->ssid);
		out->op_class = e->op_class;
		out->channel = e->channel;
		out->ftm_responder = iface_ftm_responder(e->name);
		h = fnv1a_mix(h, out->ifname, strlen(out->ifname) + 1);
		h = fnv1a_mix(h, out->bssid, strlen(out->bssid) + 1);
		h = fnv1a_mix(h, out->ssid, strlen(out->ssid) + 1);
		h = fnv1a_mix(h, &out->op_class, sizeof(out->op_class));
		h = fnv1a_mix(h, &out->channel, sizeof(out->channel));
		h = fnv1a_mix(h, &out->ftm_responder, sizeof(out->ftm_responder));
	}
	if (!msg.entries_count)
		return;
	static uint64_t last_sent_hash;
	static bool sent_once;
	if (sent_once && !iface_cache_complete(g_ifaces, g_iface_count))
		return;
	if (sent_once && h == last_sent_hash)
		return;
	for (int c = 0; c < g_cfg.controller_count; c++) {
		if (!agent_bus_request_pb_to(c, "POST", "/v1/agent/bss-inventory",
					     &msg, wavetail_BssInventoryList_fields,
					     NULL, NULL))
			continue;
		last_sent_hash = h;
		sent_once = true;
		break;
	}
}

/* ---- client beacon observations (visibility + localization) ----
 * Every beacon-report notification carries the MEASURED bssid + RCPI: one
 * report per BSS the client heard. Queue them and flush batched to the
 * controller (beacon-table reports from locate requests land here too). */
#define MAX_BCN_OBS_Q (AP_MAX_STAS * 4)
static struct bss_obs g_bcn_q[MAX_BCN_OBS_Q];
static int g_bcn_q_n;

static void queue_beacon_obs(const char *iface, const char *client,
			     const char *bssid, int rcpi, int rsni)
{
	bss_obs_push(g_bcn_q, &g_bcn_q_n, (int)(sizeof(g_bcn_q) / sizeof(g_bcn_q[0])),
		     iface, client, bssid, rcpi, rsni);
}

static void flush_beacon_obs(void)
{
	if (!g_bcn_q_n || !g_cfg.controller_count)
		return;
	while (g_bcn_q_n > 0) {
		wavetail_BeaconReport msg = wavetail_BeaconReport_init_zero;
		copy_str(msg.iface, sizeof(msg.iface), g_bcn_q[0].iface);
		copy_str(msg.client, sizeof(msg.client), g_bcn_q[0].client);
		int w = 0;
		for (int i = 0; i < g_bcn_q_n; i++) {
			if (strcmp(g_bcn_q[i].iface, g_bcn_q[0].iface) ||
			    strcmp(g_bcn_q[i].client, g_bcn_q[0].client)) {
				g_bcn_q[w++] = g_bcn_q[i];
				continue;
			}
			if (msg.reports_count < (pb_size_t)(sizeof(msg.reports) / sizeof(msg.reports[0]))) {
				wavetail_BeaconObs *o = &msg.reports[msg.reports_count++];
				copy_str(o->bssid, sizeof(o->bssid), g_bcn_q[i].bssid);
				o->rcpi = (uint32_t)g_bcn_q[i].rcpi;
				o->rsni = (uint32_t)g_bcn_q[i].rsni;
			}
		}
		g_bcn_q_n = w;
		if (!msg.reports_count)
			continue;
		for (int c = 0; c < g_cfg.controller_count; c++)
			agent_bus_request_pb_to(c, "POST", "/v1/agent/beacon-report",
						&msg, wavetail_BeaconReport_fields,
						NULL, NULL);
	}
}

/* Locate request from desired:
 * {"loc_req":{"mac":..,"seq":..,"iface":"w2v102",
 *             "request_beacon":true,"request_ranging":true,
 *             "request_bearing":true,
 *             "min_range_responders":3,
 *             "range_responders":["aa:..","bb:..",..]}}.
 * Always requests both the 802.11k beacon report and, when the controller
 * supplied FTM/NGP responders, the 802.11k FTM Range Report. Beacon table
 * mode (2) reports every BSS in the client cache without off-channel tuning;
 * clients that do not advertise table support fall back to active mode (1)
 * on the serving channel. Reports flow back through beacon-report and
 * range-report notifications. */
static void run_loc_req(json_object *root)
{
	json_object *o;
	if (!root || !json_object_object_get_ex(root, "loc_req", &o) ||
	    json_object_get_type(o) != json_type_object)
		return;
	const char *mac = json_get_string(o, "mac");
	json_object *seqo = NULL;
	if (!mac || !json_object_object_get_ex(o, "seq", &seqo) ||
	    json_object_get_type(seqo) != json_type_int)
		return;
	long long seq = json_object_get_int64(seqo);
	const char *want_iface = NULL;
	json_object *ifaceo = NULL;
	if (json_object_object_get_ex(o, "iface", &ifaceo)) {
		if (json_object_get_type(ifaceo) != json_type_string)
			return;
		want_iface = json_object_get_string(ifaceo);
		if (!want_iface)
			return;
	}
	unsigned int m[6];
	char extra[2], cmac[18];
	if (sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
		   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6 ||
	    m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
	    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
		return;
	snprintf(cmac, sizeof(cmac), "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
	bool request_beacon = json_get_bool_or(o, "request_beacon", true);
	bool request_ranging = json_get_bool_or(o, "request_ranging", false);
	bool request_bearing = json_get_bool_or(o, "request_bearing", false);
	uint32_t min_ap = 0;
	json_object *v = NULL;
	if (json_object_object_get_ex(o, "min_range_responders", &v) && v)
		min_ap = (uint32_t)json_object_get_int(v);
	char responders[16][18];
	int nresp = 0;
	json_object *ra = NULL;
	if (json_object_object_get_ex(o, "range_responders", &ra) && ra &&
	    json_object_get_type(ra) == json_type_array) {
		size_t rn = json_object_array_length(ra);
		for (size_t i = 0; i < rn && nresp < 16; i++) {
			json_object *e = json_object_array_get_idx(ra, i);
			if (!e || json_object_get_type(e) != json_type_string)
				continue;
			char bssid[18];
			if (!bss_obs_mac(json_object_get_string(e), bssid))
				continue;
			copy_str(responders[nresp], sizeof(responders[nresp]), bssid);
			nresp++;
		}
	}
	if (nresp == 0)
		request_ranging = false;
	if (min_ap == 0 || min_ap > (uint32_t)nresp || min_ap > 15)
		min_ap = (uint32_t)(nresp > 15 ? 15 : nresp);
	if (!request_beacon && !request_ranging && !request_bearing)
		return;
	char key[128];
	snprintf(key, sizeof(key), "%s|%lld|%s", cmac, seq,
		 want_iface ? want_iface : "");
	static char last_key[sizeof(key)];
	if (!strcmp(last_key, key))
		return;
	bool matched = false;
	bool multi_band = locate_req_multi_band(want_iface, request_bearing,
						request_beacon, request_ranging);
	bool multi_band_ok = false;
	unsigned seen_op_class[MAX_IFACES], seen_channel[MAX_IFACES];
	int seen_bands = 0;
	for (int i = 0; i < g_iface_count; i++) {
		if (!locate_req_iface_selected(want_iface, g_ifaces[i].name))
			continue;
		if (!g_ifaces[i].channel || !g_ifaces[i].op_class)
			continue; /* status not yet polled */
		if (multi_band &&
		    locate_req_band_seen(seen_op_class, seen_channel, seen_bands,
					 g_ifaces[i].op_class,
					 g_ifaces[i].channel))
			continue;
		matched = true;
		bool any_ok = false;
		if (request_beacon) {
			for (int attempt = 0; attempt < locate_req_attempts(); attempt++) {
				int mode = locate_req_mode(attempt);
				struct blob_buf b = {0};
				blob_buf_init(&b, 0);
				blobmsg_add_string(&b, "addr", cmac);
				blobmsg_add_u32(&b, "mode", (uint32_t)mode);
				blobmsg_add_u32(&b, "op_class", g_ifaces[i].op_class);
				blobmsg_add_u32(&b, "channel", g_ifaces[i].channel);
				blobmsg_add_u32(&b, "duration",
						(uint32_t)locate_req_duration(mode));
				int ret = ubus_invoke(g_ubus, g_ifaces[i].id,
						      "rrm_beacon_req", b.head, NULL,
						      NULL, 500);
				blob_buf_free(&b);
				if (ret == 0) {
					any_ok = true;
					fprintf(stderr,
						"locate %s: beacon report mode %d via %s\n",
						cmac, mode, g_ifaces[i].name);
					break;
				}
			}
		}
		if (request_bearing && g_ifaces[i].bssid[0] && g_ifaces[i].channel) {
			if (!request_ranging && nresp > 0) {
				const char *macs[BEARING_CAPTURE_MAX_TARGETS];
				int nmacs = 0;
				macs[nmacs++] = cmac;
				for (int r = 0; r < nresp &&
				     nmacs < BEARING_CAPTURE_MAX_TARGETS; r++)
					macs[nmacs++] = responders[r];
				/* mt76 firmware reliably reports CSI for QoS Data; active
				 * sounding frames are QoS Data even for wildcard multi-band
				 * floor verification. */
				if (bearing_capture_multi_request(
					    g_ifaces[i].name, g_ifaces[i].bssid,
					    g_ifaces[i].op_class, g_ifaces[i].channel,
					    macs, nmacs, BEARING_FRAME_TYPE_QOS_DATA))
					any_ok = true;
			} else if (bearing_capture_request(
					   cmac, g_ifaces[i].name,
					   g_ifaces[i].bssid, g_ifaces[i].op_class,
					   g_ifaces[i].channel)) {
				any_ok = true;
			}
		}
		if (request_ranging) {
			struct blob_buf b = {0};
			blob_buf_init(&b, 0);
			blobmsg_add_string(&b, "addr", cmac);
			blobmsg_add_u32(&b, "random_interval", 0);
			blobmsg_add_u32(&b, "min_ap", min_ap);
			void *list = blobmsg_open_array(&b, "responders");
			for (int r = 0; r < nresp; r++)
				blobmsg_add_string(&b, NULL, responders[r]);
			blobmsg_close_array(&b, list);
			int ret = ubus_invoke(g_ubus, g_ifaces[i].id,
					      "rrm_range_req", b.head, NULL,
					      NULL, 500);
			blob_buf_free(&b);
			if (ret == 0) {
				any_ok = true;
				fprintf(stderr,
					"locate %s: range report request via %s (%d responders)\n",
					cmac, g_ifaces[i].name, nresp);
			} else {
				fprintf(stderr,
					"locate %s: range request failed via %s: %d\n",
					cmac, g_ifaces[i].name, ret);
			}
		}
		if (any_ok) {
			if (multi_band) {
				if (seen_bands < MAX_IFACES) {
					seen_op_class[seen_bands] =
						g_ifaces[i].op_class;
					seen_channel[seen_bands] =
						g_ifaces[i].channel;
					seen_bands++;
				}
				multi_band_ok = true;
				continue;
			}
			copy_str(last_key, sizeof(last_key), key);
			return;
		}
		fprintf(stderr, "locate %s: request failed via %s\n",
			cmac, g_ifaces[i].name);
	}
	if (multi_band_ok) {
		copy_str(last_key, sizeof(last_key), key);
		return;
	}
	if (!matched)
		fprintf(stderr, "locate %s: no ready interface%s%s\n", cmac,
			want_iface ? " " : "", want_iface ? want_iface : "");
}

/* 11v BTM steering from desired: {"btm":[{"mac":..,"target":..,
 * "neighbor_report":hex,"neighbor_reports":[hex,...]}]}. The candidate list
 * carries the controller-built Neighbor Report element bodies with
 * preference subelements, in descending preference order. Same
 * (client,target) is not repeated for 10 minutes. */
static void run_btm(json_object *root)
{
	json_object *arr;
	if (!root || !json_object_object_get_ex(root, "btm", &arr) ||
	    json_object_get_type(arr) != json_type_array)
		return;
	size_t n = json_object_array_length(arr);
	time_t now = time(NULL);
	for (size_t i = 0; i < n; i++) {
		json_object *e = json_object_array_get_idx(arr, i);
		const char *mac = json_get_string(e, "mac");
		const char *target = json_get_string(e, "target");
		unsigned int m[6];
		char extra[2], cmac[18], ctgt[18];
		if (!mac || !target ||
		    sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
			   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6 ||
		    m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
		    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
			continue;
		snprintf(cmac, sizeof(cmac), "%02x:%02x:%02x:%02x:%02x:%02x",
			 m[0], m[1], m[2], m[3], m[4], m[5]);
		if (sscanf(target, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
			   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6 ||
		    m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
		    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
			continue;
		snprintf(ctgt, sizeof(ctgt), "%02x:%02x:%02x:%02x:%02x:%02x",
			 m[0], m[1], m[2], m[3], m[4], m[5]);
		const char *reports[STEER_MAX_CANDIDATES];
		size_t n_reports = steer_btm_reports_from_json(
			e, reports, STEER_MAX_CANDIDATES);
		if (n_reports == 0)
			continue;
		/* 10-minute per-(client,target) dedupe. */
		static struct { char mac[18]; char tgt[18]; time_t at; } last[AP_MAX_STAS * 4];
		static int last_n;
		int slot = -1;
		for (int j = 0; j < last_n; j++) {
			if (!strcmp(last[j].mac, cmac) && !strcmp(last[j].tgt, ctgt)) {
				slot = j;
				break;
			}
		}
		if (slot >= 0 && now - last[slot].at < 600)
			continue;
		bool sent = false;
		char list[4608];
		if (!steer_btm_args(cmac, reports, n_reports, list, sizeof(list)))
			continue;
		for (int j = 0; j < g_iface_count && !sent; j++) {
			char cmd[4800];
			fmt_buf(cmd, sizeof(cmd),
				 "ubus call hostapd.%s bss_transition_request %s 2>/dev/null",
				 g_ifaces[j].name, list);
			sent = system(cmd) == 0;
		}
		if (sent) {
			if (slot < 0 && last_n < (int)(sizeof(last) / sizeof(last[0])))
				slot = last_n++;
			if (slot >= 0) {
				copy_str(last[slot].mac, sizeof(last[slot].mac), cmac);
				copy_str(last[slot].tgt, sizeof(last[slot].tgt), ctgt);
				last[slot].at = now;
			}
			fprintf(stderr, "btm %s -> %s\n", cmac, ctgt);
		}
	}
}

/* ---------------------------------------------------------------------------
 * Operator MAC blacklist and one-shot kick/force-reauth actions.
 *
 * The controller desired state carries:
 *   "blacklist": [{"mac":"aa:bb:cc:dd:ee:ff", ...}, ...]
 *   "client_actions": [{"mac":"...","action":"kick"|"reauth","seq":N}, ...]
 *
 * Blacklist entries are reconciled onto every hostapd BSS via the standard
 * ubus del_client method. Hostapd expects ban_time in milliseconds (and the
 * 24.10 implementation overflows above ~2.1M ms), so we use 30 minutes and
 * refresh every 10 minutes. Bans are re-applied after an AP/hostapd restart.
 * Unblacklisting calls del_client with ban_time=0 to clear the per-BSS ban.
 * One-shot actions are de-duplicated by seq; kick omits ban_time so it never
 * clears an active blacklist ban, while reauth also removes any AP PMKSA.
 * ------------------------------------------------------------------------- */
#define MAX_BLACKLIST CLIENT_POLICY_MAX_BLACKLIST

struct blacklist_applied {
	char mac[18];
	time_t applied_at;
	uint64_t iface_mask;
};

static struct blacklist_applied g_blacklist_applied[MAX_BLACKLIST];
static int g_blacklist_n;
static char g_blacklist_desired[MAX_BLACKLIST][18];
static int g_blacklist_desired_n;
static bool g_blacklist_reconciled;
static char g_blacklist_ifaces[MAX_IFACES][64];
static uint32_t g_blacklist_iface_ids[MAX_IFACES];
static int g_blacklist_iface_count;
static bool g_policy_ifaces_stale;
static bool g_blacklist_force_reapply;

static void policy_on_iface_reconf(void)
{
	g_policy_ifaces_stale = true;
	g_blacklist_force_reapply = true;
	g_neighbor_db_applied_n = 0;
}

static void ensure_policy_ifaces(void)
{
	static uint64_t last_lookup;
	if (!g_ubus)
		return;
	uint64_t now = now_ms();
	bool force = g_policy_ifaces_stale;
	int want = g_iface_count;
	if (!force && g_iface_count > 0) {
		if (g_cfg.beacon_policy_enabled)
			return;
		if (last_lookup && now - last_lookup < 30000)
			return;
	}
	if (!force && last_lookup && now - last_lookup < 5000)
		return;
	last_lookup = now;
	struct lookup_ctx lc = {0};
	if (ubus_lookup(g_ubus, NULL, lookup_cb, &lc) < 0)
		return;
	if (lc.count > 0 && lc.count >= want)
		g_policy_ifaces_stale = false;
	iface_cache_merge(g_ifaces, &g_iface_count, lc.ifaces, lc.count);
}

static bool blacklist_ifaces_changed(void)
{
	if (g_blacklist_iface_count != g_iface_count)
		return true;
	for (int i = 0; i < g_iface_count; i++) {
		if (g_blacklist_iface_ids[i] != g_ifaces[i].id ||
		    strncmp(g_blacklist_ifaces[i], g_ifaces[i].name,
			    sizeof(g_blacklist_ifaces[i])) != 0)
			return true;
	}
	return false;
}

static void snapshot_blacklist_ifaces(void)
{
	g_blacklist_iface_count = g_iface_count;
	for (int i = 0; i < g_iface_count; i++) {
		g_blacklist_iface_ids[i] = g_ifaces[i].id;
		snprintf(g_blacklist_ifaces[i], sizeof(g_blacklist_ifaces[i]),
			 "%s", g_ifaces[i].name);
	}
}

static int del_client_ubus(uint32_t iface_id, const char *mac, uint32_t reason,
			   bool deauth, uint32_t ban_time_ms, bool with_ban)
{
	if (!g_ubus || !iface_id || !mac)
		return -1;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "addr", mac);
	blobmsg_add_u32(&b, "reason", reason);
	blobmsg_add_u8(&b, "deauth", deauth ? 1 : 0);
	if (with_ban)
		blobmsg_add_u32(&b, "ban_time", ban_time_ms);
	int ret = ubus_invoke(g_ubus, iface_id, "del_client", b.head, NULL, NULL, 200);
	blob_buf_free(&b);
	return ret;
}

static bool blacklist_desired_has(const char *cmac)
{
	for (int i = 0; i < g_blacklist_desired_n; i++)
		if (!strcmp(g_blacklist_desired[i], cmac))
			return true;
	return false;
}

static void blacklist_desired_add(const char *cmac)
{
	if (blacklist_desired_has(cmac) || g_blacklist_desired_n >= MAX_BLACKLIST)
		return;
	copy_str(g_blacklist_desired[g_blacklist_desired_n++], 18, cmac);
}

struct ban_list_ctx {
	char macs[MAX_BLACKLIST][18];
	int n;
};

static void list_bans_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	(void)type;
	if (!req || !msg)
		return;
	enum { BANS_CLIENTS, __BANS_MAX };
	static const struct blobmsg_policy p[__BANS_MAX] = {
		[BANS_CLIENTS] = { .name = "clients", .type = BLOBMSG_TYPE_ARRAY },
	};
	struct blob_attr *tb[__BANS_MAX] = {0};
	blobmsg_parse(p, __BANS_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
	struct ban_list_ctx *ctx = req->priv;
	if (!ctx || !tb[BANS_CLIENTS])
		return;
	struct blob_attr *attr;
	int rem;
	blobmsg_for_each_attr(attr, tb[BANS_CLIENTS], rem) {
		if (blobmsg_type(attr) != BLOBMSG_TYPE_STRING)
			continue;
		char cmac[18];
		if (!client_policy_mac(blobmsg_get_string(attr), cmac))
			continue;
		if (blacklist_desired_has(cmac))
			continue;
		bool dup = false;
		for (int i = 0; i < ctx->n; i++)
			if (!strcmp(ctx->macs[i], cmac)) { dup = true; break; }
		if (dup || ctx->n >= MAX_BLACKLIST)
			continue;
		copy_str(ctx->macs[ctx->n++], sizeof(ctx->macs[0]), cmac);
	}
}

struct ban_has_ctx {
	const char *mac;
	bool found;
};

static void ban_has_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	(void)type;
	if (!req || !msg)
		return;
	enum { BANS_CLIENTS, __BANS_MAX };
	static const struct blobmsg_policy p[__BANS_MAX] = {
		[BANS_CLIENTS] = { .name = "clients", .type = BLOBMSG_TYPE_ARRAY },
	};
	struct blob_attr *tb[__BANS_MAX] = {0};
	blobmsg_parse(p, __BANS_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
	struct ban_has_ctx *ctx = req->priv;
	if (!ctx || !tb[BANS_CLIENTS])
		return;
	struct blob_attr *attr;
	int rem;
	blobmsg_for_each_attr(attr, tb[BANS_CLIENTS], rem) {
		if (blobmsg_type(attr) != BLOBMSG_TYPE_STRING)
			continue;
		char cmac[18];
		if (!client_policy_mac(blobmsg_get_string(attr), cmac))
			continue;
		if (!strcmp(cmac, ctx->mac)) {
			ctx->found = true;
			return;
		}
	}
}

/* Only clear a ban on BSSes that actually have one: hostapd's del_client
 * also disassociates a currently connected station, so calling it
 * unconditionally on every BSS would flap clients that are not banned
 * (e.g. the serving BSS after unblacklisting). */
static bool iface_has_ban(uint32_t iface_id, const char *cmac)
{
	if (!g_ubus || !iface_id || !cmac)
		return false;
	struct ban_has_ctx ctx = { .mac = cmac, .found = false };
	if (ubus_invoke(g_ubus, iface_id, "list_bans", NULL, ban_has_cb,
			&ctx, 100) != 0)
		return true;
	return ctx.found;
}

/* On first contact after agent restart, hostapd may still hold bans from a
 * previous agent lifetime, including MACs unblacklisted while the agent was
 * down. Query each BSS's ban list and clear entries not in the desired set. */
static void reconcile_existing_bans(void)
{
	if (g_blacklist_reconciled || g_iface_count <= 0)
		return;
	bool all_ok = true;
	for (int i = 0; i < g_iface_count; i++) {
		struct ban_list_ctx ctx;
		memset(&ctx, 0, sizeof(ctx));
		if (ubus_invoke(g_ubus, g_ifaces[i].id, "list_bans", NULL,
				list_bans_cb, &ctx, 100) != 0) {
			all_ok = false;
			continue;
		}
		for (int k = 0; k < ctx.n; k++)
			if (del_client_ubus(g_ifaces[i].id, ctx.macs[k], 3, false, 0, true) != 0)
				all_ok = false;
	}
	if (all_ok)
		g_blacklist_reconciled = true;
}

static void pmksa_del_ubus(uint32_t iface_id, const char *mac)
{
	if (!g_ubus || !iface_id || !mac)
		return;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "addr", mac);
	ubus_invoke(g_ubus, iface_id, "wavetail_pmksa_del", b.head, NULL, NULL, 50);
	blob_buf_free(&b);
}

static void run_blacklist(json_object *root)
{
	json_object *arr;
	if (!root || !json_object_object_get_ex(root, "blacklist", &arr) ||
	    json_object_get_type(arr) != json_type_array)
		return;
	ensure_policy_ifaces();
	if (blacklist_ifaces_changed()) {
		/* Iface set/order/ids changed: force re-apply of every desired
		 * entry on the current BSSes, while keeping previously-applied
		 * entries so removed ones can still have their bans cleared. */
		snapshot_blacklist_ifaces();
		for (int i = 0; i < g_blacklist_n; i++)
			g_blacklist_applied[i].iface_mask = 0;
	}
	if (g_blacklist_force_reapply) {
		/* wifi reconf may restart hostapd even with reused ubus IDs. */
		g_blacklist_force_reapply = false;
		for (int i = 0; i < g_blacklist_n; i++) {
			g_blacklist_applied[i].iface_mask = 0;
			g_blacklist_applied[i].applied_at = 0;
		}
	}
	if (g_iface_count <= 0)
		return;
	time_t now = time(NULL);
	bool keep[MAX_BLACKLIST] = {0};
	g_blacklist_desired_n = 0;
	size_t n = json_object_array_length(arr);
	for (size_t i = 0; i < n; i++) {
		json_object *e = json_object_array_get_idx(arr, i);
		json_object *mo = NULL;
		if (!e || json_object_get_type(e) != json_type_object ||
		    !json_object_object_get_ex(e, "mac", &mo) ||
		    json_object_get_type(mo) != json_type_string)
			continue;
		const char *mac = json_object_get_string(mo);
		char cmac[18];
		if (!client_policy_mac(mac, cmac))
			continue;
		blacklist_desired_add(cmac);
		int slot = -1;
		for (int j = 0; j < g_blacklist_n; j++) {
			if (!strcmp(g_blacklist_applied[j].mac, cmac)) {
				slot = j;
				break;
			}
		}
		if (slot < 0) {
			if (g_blacklist_n >= MAX_BLACKLIST)
				continue;
			slot = g_blacklist_n++;
			memset(&g_blacklist_applied[slot], 0, sizeof(g_blacklist_applied[slot]));
			snprintf(g_blacklist_applied[slot].mac,
				 sizeof(g_blacklist_applied[slot].mac), "%s", cmac);
		}
		keep[slot] = true;
		uint64_t current = 0;
		for (int j = 0; j < g_iface_count && j < 64; j++)
			current |= (1ULL << j);
		struct blacklist_applied *ap = &g_blacklist_applied[slot];
		bool due = client_policy_reban_due(now, ap->applied_at, CLIENT_POLICY_REBAN_S);
		uint64_t target = due ? current : (current & ~ap->iface_mask);
		if (!target)
			continue;
		uint64_t applied = ap->iface_mask;
		for (int j = 0; j < g_iface_count && j < 64; j++) {
			if (!(target & (1ULL << j)))
				continue;
			if (del_client_ubus(g_ifaces[j].id, cmac, 3, true,
					    CLIENT_POLICY_BAN_TIME_MS, true) == 0)
				applied |= (1ULL << j);
			else
				applied &= ~(1ULL << j);
		}
		ap->iface_mask = applied;
		if (applied == current)
			ap->applied_at = now;
	}
	/* Clear bans for entries removed from the controller blacklist on
	 * every current BSS that actually has the ban (not just previously-
	 * applied masks, so an iface reorder/restart cannot strand a ban).
	 * Retry next poll on failure. */
	int w = 0;
	for (int i = 0; i < g_blacklist_n; i++) {
		if (!keep[i]) {
			struct blacklist_applied *ap = &g_blacklist_applied[i];
			bool cleared = true;
			uint64_t mask = ap->iface_mask;
			for (int j = 0; j < g_iface_count && j < 64; j++) {
				if (!iface_has_ban(g_ifaces[j].id, ap->mac)) {
					mask &= ~(1ULL << j);
					continue;
				}
				if (del_client_ubus(g_ifaces[j].id, ap->mac, 3, false, 0, true) == 0)
					mask &= ~(1ULL << j);
				else
					cleared = false;
			}
			ap->iface_mask = mask;
			if (cleared)
				continue;
			keep[i] = true;
		}
		if (w != i)
			g_blacklist_applied[w] = g_blacklist_applied[i];
		w++;
	}
	g_blacklist_n = w;
	reconcile_existing_bans();
}

static void blacklist_apply_now(const char *mac, bool banned)
{
	char cmac[18];
	if (!client_policy_mac(mac, cmac))
		return;
	ensure_policy_ifaces();
	if (g_iface_count <= 0)
		return;
	time_t now = time(NULL);
	if (banned) {
		blacklist_desired_add(cmac);
		int slot = -1;
		for (int j = 0; j < g_blacklist_n; j++) {
			if (!strcmp(g_blacklist_applied[j].mac, cmac)) {
				slot = j;
				break;
			}
		}
		if (slot < 0) {
			if (g_blacklist_n >= MAX_BLACKLIST)
				return;
			slot = g_blacklist_n++;
			memset(&g_blacklist_applied[slot], 0,
			       sizeof(g_blacklist_applied[slot]));
			snprintf(g_blacklist_applied[slot].mac,
				 sizeof(g_blacklist_applied[slot].mac), "%s", cmac);
		}
		struct blacklist_applied *ap = &g_blacklist_applied[slot];
		uint64_t applied = ap->iface_mask;
		for (int j = 0; j < g_iface_count && j < 64; j++) {
			if (del_client_ubus(g_ifaces[j].id, cmac, 3, true,
					    CLIENT_POLICY_BAN_TIME_MS, true) == 0)
				applied |= (1ULL << j);
			else
				applied &= ~(1ULL << j);
		}
		ap->iface_mask = applied;
		uint64_t current = 0;
		for (int j = 0; j < g_iface_count && j < 64; j++)
			current |= (1ULL << j);
		if (applied == current)
			ap->applied_at = now;
		return;
	}
	/* Unban: clear only BSSes that actually hold the ban, so a connected
	 * station on an unbanned BSS is not disassociated by del_client. */
	uint64_t remaining = 0;
	for (int j = 0; j < g_iface_count && j < 64; j++) {
		if (!iface_has_ban(g_ifaces[j].id, cmac))
			continue;
		if (del_client_ubus(g_ifaces[j].id, cmac, 3, false, 0, true) != 0)
			remaining |= (1ULL << j);
	}
	int w = 0;
	for (int i = 0; i < g_blacklist_n; i++) {
		if (!strcmp(g_blacklist_applied[i].mac, cmac)) {
			if (!remaining)
				continue;
			g_blacklist_applied[i].iface_mask = remaining;
			g_blacklist_applied[i].applied_at = 0;
		}
		if (w != i)
			g_blacklist_applied[w] = g_blacklist_applied[i];
		w++;
	}
	g_blacklist_n = w;
}

static void apply_blacklist_push(const char *body)
{
	if (!body)
		return;
	json_object *root = json_tokener_parse(body);
	if (!root)
		return;
	json_object *mo = NULL, *bo = NULL;
	if (json_object_object_get_ex(root, "mac", &mo) &&
	    json_object_object_get_ex(root, "banned", &bo) &&
	    json_object_get_type(mo) == json_type_string &&
	    json_object_get_type(bo) == json_type_boolean)
		blacklist_apply_now(json_object_get_string(mo),
				    json_object_get_boolean(bo) != 0);
	json_object_put(root);
}

static struct { char mac[18]; long long seq; } g_client_action_last[MAX_BLACKLIST];
static int g_client_action_last_n;
static int g_client_action_last_next;

/* Apply one kick/reauth action immediately (from the desired poll or a bus
 * push). Shared dedup state keeps the two paths from firing twice. */
static bool client_action_apply(const char *mac, const char *action, long long seq)
{
	char cmac[18];
	if (!client_policy_mac(mac, cmac))
		return false;
	bool reauth = !strcmp(action, "reauth");
	if (!reauth && strcmp(action, "kick"))
		return false;
	ensure_policy_ifaces();
	if (g_iface_count <= 0)
		return false;
	int slot = -1;
	for (int j = 0; j < g_client_action_last_n; j++) {
		if (!strcmp(g_client_action_last[j].mac, cmac)) {
			slot = j;
			break;
		}
	}
	if (slot >= 0 && g_client_action_last[slot].seq == seq)
		return true;
	bool all_ok = true;
	for (int j = 0; j < g_iface_count; j++) {
		if (reauth)
			pmksa_del_ubus(g_ifaces[j].id, cmac);
		if (del_client_ubus(g_ifaces[j].id, cmac, reauth ? 2 : 3,
				    true, 0, false) != 0)
			all_ok = false;
	}
	if (!all_ok)
		return false;
	if (slot < 0) {
		if (g_client_action_last_n < MAX_BLACKLIST)
			slot = g_client_action_last_n++;
		else {
			slot = g_client_action_last_next;
			g_client_action_last_next = (g_client_action_last_next + 1) % MAX_BLACKLIST;
		}
	}
	snprintf(g_client_action_last[slot].mac,
		 sizeof(g_client_action_last[slot].mac), "%s", cmac);
	g_client_action_last[slot].seq = seq;
	fprintf(stderr, "%s %s\n", reauth ? "reauth" : "kick", cmac);
	return true;
}

static void run_client_actions(json_object *root)
{
	json_object *arr;
	if (!root || !json_object_object_get_ex(root, "client_actions", &arr) ||
	    json_object_get_type(arr) != json_type_array)
		return;
	size_t n = json_object_array_length(arr);
	for (size_t i = 0; i < n; i++) {
		json_object *e = json_object_array_get_idx(arr, i);
		json_object *mo = NULL, *ao = NULL, *seqo = NULL;
		if (!e || json_object_get_type(e) != json_type_object ||
		    !json_object_object_get_ex(e, "mac", &mo) ||
		    !json_object_object_get_ex(e, "action", &ao) ||
		    !json_object_object_get_ex(e, "seq", &seqo) ||
		    json_object_get_type(mo) != json_type_string ||
		    json_object_get_type(ao) != json_type_string ||
		    json_object_get_type(seqo) != json_type_int)
			continue;
		(void)client_action_apply(json_object_get_string(mo),
					  json_object_get_string(ao),
					  json_object_get_int64(seqo));
	}
}

static void apply_client_action_push(const char *body)
{
	if (!body)
		return;
	json_object *root = json_tokener_parse(body);
	if (!root)
		return;
	json_object *mo = NULL, *ao = NULL, *seqo = NULL;
	if (json_object_object_get_ex(root, "mac", &mo) &&
	    json_object_object_get_ex(root, "action", &ao) &&
	    json_object_object_get_ex(root, "seq", &seqo) &&
	    json_object_get_type(mo) == json_type_string &&
	    json_object_get_type(ao) == json_type_string &&
	    json_object_get_type(seqo) == json_type_int)
		(void)client_action_apply(json_object_get_string(mo),
					  json_object_get_string(ao),
					  json_object_get_int64(seqo));
	json_object_put(root);
}

#define AGENT_FP_QUEUE_MAX 64
static char *g_fp_events[AGENT_FP_QUEUE_MAX];
static int g_fp_event_n;
static time_t g_fp_last_flush;

void agent_fp_observe(const char *json)
{
	if (!json || !*json)
		return;
	char *copy = strdup(json);
	if (!copy)
		return;
	if (g_fp_event_n >= AGENT_FP_QUEUE_MAX) {
		free(g_fp_events[0]);
		memmove(&g_fp_events[0], &g_fp_events[1], sizeof(g_fp_events[0]) * (AGENT_FP_QUEUE_MAX - 1));
		g_fp_event_n--;
	}
	g_fp_events[g_fp_event_n++] = copy;
}

static void flush_fp_events(void)
{
	time_t now = time(NULL);
	if (g_fp_event_n <= 0)
		return;
	/* Send the association clock before its first local DHCP batch. */
	if (g_pending_assoc_n > 0)
		return;
	if (g_fp_event_n < 16 && now - g_fp_last_flush < 2)
		return;
	g_fp_last_flush = now;
	while (g_fp_event_n > 0) {
		int take = g_fp_event_n > 16 ? 16 : g_fp_event_n;
		wavetail_FingerprintReport msg = wavetail_FingerprintReport_init_zero;
		for (int i = 0; i < take; i++) {
			json_object *ev = json_tokener_parse(g_fp_events[i]);
			if (!ev)
				continue;
			wavetail_FingerprintEvent *out = &msg.events[msg.events_count];
			const char *ty = json_get_string(ev, "type");
			if (ty)
				copy_str(out->type, sizeof(out->type), ty);
			json_object *v = NULL;
			if (json_object_object_get_ex(ev, "vlan", &v) && v)
				out->vlan = (uint32_t)json_object_get_int64(v);
			if (json_object_object_get_ex(ev, "observed_mono_ms", &v) && v) {
				out->has_observed_mono_ms = true;
				out->observed_mono_ms = (uint64_t)json_object_get_int64(v);
			}
			const char *fh = json_get_string(ev, "frame");
			if (fh) {
				int flen = hex_to_bytes(fh, out->frame.bytes, sizeof(out->frame.bytes));
				if (flen > 0)
					out->frame.size = (pb_size_t)flen;
			}
			json_object_put(ev);
			msg.events_count++;
		}
		if (msg.events_count) {
			for (int c = 0; c < g_cfg.controller_count; c++)
				agent_bus_request_pb_to(c, "POST", "/v1/agent/fingerprint",
							&msg, wavetail_FingerprintReport_fields,
							NULL, NULL);
		}
		for (int i = 0; i < take; i++)
			free(g_fp_events[i]);
		memmove(&g_fp_events[0], &g_fp_events[take], sizeof(g_fp_events[0]) * (g_fp_event_n - take));
		g_fp_event_n -= take;
	}
}

static bool safe_mdns_mac(const char *s)
{
	if (!s || strlen(s) != 17) return false;
	for (int i = 0; i < 17; i++) {
		if (i % 3 == 2) {
			if (s[i] != ':') return false;
		} else if (!isxdigit((unsigned char)s[i])) return false;
	}
	return true;
}

static bool safe_mdns_service(const char *s)
{
	if (!s || s[0] != '_' || strlen(s) < 6 || strlen(s) > 31) return false;
	for (const char *p = s; *p; p++)
		if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-' && *p != '.')
			return false;
	return true;
}

static void apply_desired_mdns_policy(json_object *root)
{
	bool active = json_get_bool_or(root, "mdns_whitelist_active", false);
	const char *tmp = "/etc/wavetail/mdns.policy.tmp";
	FILE *f = fopen(tmp, "w");
	if (!f) return;
	fprintf(f, "active %d\n", active ? 1 : 0);
	json_object *arr = NULL;
	if (json_object_object_get_ex(root, "mdns_devices", &arr) &&
	    json_object_get_type(arr) == json_type_array) {
		size_t n = json_object_array_length(arr);
		for (size_t i = 0; i < n && i < 64; i++) {
			json_object *d = json_object_array_get_idx(arr, i);
			if (!d || json_object_get_type(d) != json_type_object) continue;
			const char *mac = json_get_string(d, "mac");
			if (!safe_mdns_mac(mac)) continue;
			json_object *svcs = NULL;
			if (!json_object_object_get_ex(d, "services", &svcs) ||
			    json_object_get_type(svcs) != json_type_array)
				continue;
			fprintf(f, "device %s", mac);
			size_t m = json_object_array_length(svcs);
			for (size_t j = 0; j < m && j < 32; j++) {
				const char *svc = json_object_get_string(json_object_array_get_idx(svcs, j));
				if (safe_mdns_service(svc)) fprintf(f, " %s", svc);
			}
			fprintf(f, "\n");
		}
	}
	if (fclose(f) != 0 || rename(tmp, "/etc/wavetail/mdns.policy") != 0) {
		unlink(tmp);
		fprintf(stderr, "mdns.policy write failed\n");
	}
}

static void apply_desired_acl_nft(json_object *root)
{
	static uint64_t last_hash;
	static bool applied;
	json_object *o = NULL;
	const char *txt = NULL;
	bool has = root &&
		json_object_object_get_ex(root, "acl_nft", &o) &&
		o && json_object_get_type(o) == json_type_string &&
		json_object_get_string(o)[0] != 0;
	if (has)
		txt = json_object_get_string(o);
	uint64_t h = has ? fnv1a(txt) : 0;
	if (applied && h == last_hash)
		return;
	const char *path = "/etc/wavetail/acl.nft";
	if (!has) {
		(void)system("nft delete table bridge wavetail_acl 2>/dev/null");
		unlink(path);
		last_hash = h;
		applied = true;
		return;
	}
	char tmp[160];
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
	if (fd < 0) {
		fprintf(stderr, "acl.nft write failed\n");
		return;
	}
	FILE *f = fdopen(fd, "w");
	if (!f) {
		close(fd);
		unlink(tmp);
		fprintf(stderr, "acl.nft fdopen failed\n");
		return;
	}
	bool ok = fputs("table bridge wavetail_acl\ndelete table bridge wavetail_acl\n", f) >= 0 &&
		fputs(txt, f) >= 0;
	if (fflush(f) != 0)
		ok = false;
	if (fclose(f) != 0)
		ok = false;
	if (ok && rename(tmp, path) != 0)
		ok = false;
	if (!ok) {
		unlink(tmp);
		fprintf(stderr, "acl.nft write/rename failed\n");
		return;
	}
	if (system("nft -f /etc/wavetail/acl.nft") != 0) {
		fprintf(stderr, "acl.nft apply failed\n");
		return;
	}
	last_hash = h;
	applied = true;
}

static void apply_desired_ops(json_object *root)
{
	const char *domain = json_get_string(root, "probe_domain");
	int expected = 0;
	json_object *mo = NULL;
	if (json_object_object_get_ex(root, "mtu", &mo) &&
	    json_object_get_type(mo) == json_type_int)
		expected = json_object_get_int(mo);
	int vlans[16];
	int nv = 0;
	json_object *arr = NULL;
	if (json_object_object_get_ex(root, "probe_vlans", &arr) &&
	    json_object_get_type(arr) == json_type_array) {
		size_t n = json_object_array_length(arr);
		for (size_t i = 0; i < n && nv < 16; i++) {
			json_object *v = json_object_array_get_idx(arr, i);
			if (v && json_object_get_type(v) == json_type_int) {
				int vid = json_object_get_int(v);
				if (vid > 0 && vid < 4095)
					vlans[nv++] = vid;
			}
		}
	}
	ops_probe_set_config(domain, expected, vlans, nv);
}

static void pb_obj_add_str(json_object *o, const char *k, const char *v, bool always)
{
	if (always || (v && *v))
		json_object_object_add(o, k, json_object_new_string(v ? v : ""));
}

static json_object *desired_profile_to_json(const wavetail_DesiredProfile *p)
{
	json_object *o = json_object_new_object();
	if (!o) return NULL;
	if (p->has_enabled) json_object_object_add(o, "enabled", json_object_new_boolean(p->enabled));
	pb_obj_add_str(o, "ifaces", p->ifaces, true);
	pb_obj_add_str(o, "ifname", p->ifname, true);
	pb_obj_add_str(o, "device", p->device, true);
	pb_obj_add_str(o, "ssid", p->ssid, true);
	pb_obj_add_str(o, "encryption", p->encryption, true);
	pb_obj_add_str(o, "key", p->key, true);
	pb_obj_add_str(o, "country", p->country, false);
	pb_obj_add_str(o, "tunnel_mode", p->tunnel_mode, false);
	if (p->has_vlan) json_object_object_add(o, "vlan", json_object_new_int(p->vlan));
	if (p->has_dynamic_vlan) json_object_object_add(o, "dynamic_vlan", json_object_new_boolean(p->dynamic_vlan));
	if (p->dynamic_vlans_count) {
		json_object *a = json_object_new_array();
		for (pb_size_t i = 0; i < p->dynamic_vlans_count; i++)
			json_object_array_add(a, json_object_new_int((int)p->dynamic_vlans[i]));
		json_object_object_add(o, "dynamic_vlans", a);
	}
	if (p->has_controller_handshake) json_object_object_add(o, "controller_handshake", json_object_new_boolean(p->controller_handshake));
	if (p->has_ftm_responder) json_object_object_add(o, "ftm_responder", json_object_new_boolean(p->ftm_responder));
	if (p->has_client_isolation) json_object_object_add(o, "client_isolation", json_object_new_boolean(p->client_isolation));
	if (p->has_ft) json_object_object_add(o, "ft", json_object_new_boolean(p->ft));
	if (p->has_okc) json_object_object_add(o, "okc", json_object_new_boolean(p->okc));
	if (p->has_hidden_ssid) json_object_object_add(o, "hidden_ssid", json_object_new_boolean(p->hidden_ssid));
	pb_obj_add_str(o, "owe_transition_ifname", p->owe_transition_ifname, false);
	pb_obj_add_str(o, "mobility_domain", p->mobility_domain, false);
	pb_obj_add_str(o, "r0kh_id", p->r0kh_id, false);
	pb_obj_add_str(o, "ft_iface", p->ft_iface, false);
	if (p->r0kh_count) {
		json_object *a = json_object_new_array();
		for (pb_size_t i = 0; i < p->r0kh_count; i++)
			json_object_array_add(a, json_object_new_string(p->r0kh[i]));
		json_object_object_add(o, "r0kh", a);
	}
	if (p->r1kh_count) {
		json_object *a = json_object_new_array();
		for (pb_size_t i = 0; i < p->r1kh_count; i++)
			json_object_array_add(a, json_object_new_string(p->r1kh[i]));
		json_object_object_add(o, "r1kh", a);
	}
	pb_obj_add_str(o, "htmode", p->htmode, false);
	pb_obj_add_str(o, "dtim_period", p->dtim_period, false);
	if (p->has_ofdma) json_object_object_add(o, "ofdma", json_object_new_boolean(p->ofdma));
	if (p->has_mu_mimo) json_object_object_add(o, "mu_mimo", json_object_new_boolean(p->mu_mimo));
	if (p->has_airtime_fairness) json_object_object_add(o, "airtime_fairness", json_object_new_boolean(p->airtime_fairness));
	if (p->has_beacon_interval) json_object_object_add(o, "beacon_interval", json_object_new_int(p->beacon_interval));
	if (p->private_psks_count) {
		json_object *a = json_object_new_array();
		for (pb_size_t i = 0; i < p->private_psks_count; i++) {
			const wavetail_DesiredPrivatePsk *ps = &p->private_psks[i];
			json_object *e = json_object_new_object();
			pb_obj_add_str(e, "name", ps->name, false);
			pb_obj_add_str(e, "mac", ps->mac, false);
			pb_obj_add_str(e, "key", ps->key, true);
			if (ps->has_vlan) json_object_object_add(e, "vlan", json_object_new_int((int)ps->vlan));
			pb_obj_add_str(e, "client_role", ps->client_role, false);
			json_object_array_add(a, e);
		}
		json_object_object_add(o, "private_psks", a);
	}
	pb_obj_add_str(o, "band", p->band, false);
	return o;
}

static json_object *desired_pb_to_json(const wavetail_DesiredState *m)
{
	json_object *root = json_object_new_object();
	if (!root) return NULL;
	if (m->has_ap_ipsec) json_object_object_add(root, "ap_ipsec", json_object_new_boolean(m->ap_ipsec));
	if (m->has_ap_wireguard) json_object_object_add(root, "ap_wireguard", json_object_new_boolean(m->ap_wireguard));
	if (m->has_min_rate_2g) json_object_object_add(root, "min_rate_2g", json_object_new_int(m->min_rate_2g));
	if (m->has_min_rate_5g) json_object_object_add(root, "min_rate_5g", json_object_new_int(m->min_rate_5g));
	if (m->has_mtu) json_object_object_add(root, "mtu", json_object_new_int(m->mtu));
	pb_obj_add_str(root, "probe_domain", m->probe_domain, false);
	json_object *arr = json_object_new_array();
	for (pb_size_t i = 0; i < m->probe_vlans_count; i++)
		json_object_array_add(arr, json_object_new_int((int)m->probe_vlans[i]));
	json_object_object_add(root, "probe_vlans", arr);
	json_object *uci = json_object_new_object();
	for (pb_size_t i = 0; i < m->uci_count; i++)
		json_object_object_add(uci, m->uci[i].key, json_object_new_string(m->uci[i].value));
	json_object_object_add(root, "uci", uci);
	json_object *profiles = json_object_new_array();
	for (pb_size_t i = 0; i < m->profiles_count; i++)
		json_object_array_add(profiles, desired_profile_to_json(&m->profiles[i]));
	json_object_object_add(root, "profiles", profiles);
	json_object *vlans = json_object_new_object();
	for (pb_size_t i = 0; i < m->vlans_count; i++) {
		const wavetail_DesiredVlanEntry *ve = &m->vlans[i];
		json_object *v = json_object_new_object();
		pb_obj_add_str(v, "tunnel_mode", ve->value.tunnel_mode, false);
		if (ve->value.has_vni) json_object_object_add(v, "vni", json_object_new_int(ve->value.vni));
		json_object_object_add(vlans, ve->key, v);
	}
	json_object_object_add(root, "vlans", vlans);
	json_object *uplinks = json_object_new_object();
	for (pb_size_t i = 0; i < m->controller_uplinks_count; i++)
		json_object_object_add(uplinks, m->controller_uplinks[i].key,
				       json_object_new_boolean(m->controller_uplinks[i].value));
	json_object_object_add(root, "controller_uplinks", uplinks);
	if (m->has_mdns_whitelist_active)
		json_object_object_add(root, "mdns_whitelist_active", json_object_new_boolean(m->mdns_whitelist_active));
	json_object *mdns = json_object_new_array();
	for (pb_size_t i = 0; i < m->mdns_devices_count; i++) {
		json_object *d = json_object_new_object();
		pb_obj_add_str(d, "mac", m->mdns_devices[i].mac, true);
		json_object *svcs = json_object_new_array();
		for (pb_size_t j = 0; j < m->mdns_devices[i].services_count; j++)
			json_object_array_add(svcs, json_object_new_string(m->mdns_devices[i].services[j]));
		json_object_object_add(d, "services", svcs);
		json_object_array_add(mdns, d);
	}
	json_object_object_add(root, "mdns_devices", mdns);
	pb_obj_add_str(root, "acl_nft", m->acl_nft, true);
	json_object *neighbors = json_object_new_object();
	for (pb_size_t i = 0; i < m->neighbors_count; i++) {
		json_object *a = json_object_new_array();
		const wavetail_DesiredNeighborList *nl = &m->neighbors[i];
		for (pb_size_t j = 0; j < nl->entries_count; j++) {
			json_object *e = json_object_new_object();
			pb_obj_add_str(e, "bssid", nl->entries[j].bssid, true);
			pb_obj_add_str(e, "ssid", nl->entries[j].ssid, true);
			pb_obj_add_str(e, "neighbor_report", nl->entries[j].neighbor_report, true);
			json_object_array_add(a, e);
		}
		json_object_object_add(neighbors, nl->ifname, a);
	}
	json_object_object_add(root, "neighbors", neighbors);
	arr = json_object_new_array();
	for (pb_size_t i = 0; i < m->btm_count; i++) {
		json_object *e = json_object_new_object();
		pb_obj_add_str(e, "mac", m->btm[i].mac, true);
		pb_obj_add_str(e, "target", m->btm[i].target, true);
		pb_obj_add_str(e, "neighbor_report", m->btm[i].neighbor_report, true);
		json_object *reports = json_object_new_array();
		for (pb_size_t j = 0; j < m->btm[i].neighbor_reports_count; j++)
			json_object_array_add(reports,
					      json_object_new_string(m->btm[i].neighbor_reports[j]));
		json_object_object_add(e, "neighbor_reports", reports);
		json_object_array_add(arr, e);
	}
	json_object_object_add(root, "btm", arr);
	if (m->has_loc_req) {
		json_object *e = json_object_new_object();
		pb_obj_add_str(e, "mac", m->loc_req.mac, true);
		json_object_object_add(e, "seq", json_object_new_int64((int64_t)m->loc_req.seq));
		pb_obj_add_str(e, "iface", m->loc_req.iface, false);
		json_object_object_add(e, "request_beacon",
			json_object_new_boolean(m->loc_req.request_beacon));
		json_object_object_add(e, "request_ranging",
			json_object_new_boolean(m->loc_req.request_ranging));
		json_object_object_add(e, "request_bearing",
			json_object_new_boolean(m->loc_req.request_bearing));
		json_object_object_add(e, "min_range_responders",
			json_object_new_int((int)m->loc_req.min_range_responders));
		if (m->loc_req.range_responders_count) {
			json_object *ra = json_object_new_array();
			for (pb_size_t i = 0; i < m->loc_req.range_responders_count; i++)
				json_object_array_add(ra,
					json_object_new_string(m->loc_req.range_responders[i]));
			json_object_object_add(e, "range_responders", ra);
		}
		json_object_object_add(root, "loc_req", e);
	}
	arr = json_object_new_array();
	for (pb_size_t i = 0; i < m->sounding_count; i++) {
		const wavetail_DesiredSounding *snd = &m->sounding[i];
		json_object *e = json_object_new_object();
		pb_obj_add_str(e, "ifname", snd->ifname, true);
		pb_obj_add_str(e, "local_bssid", snd->local_bssid, true);
		pb_obj_add_str(e, "peer_bssid", snd->peer_bssid, true);
		pb_obj_add_str(e, "ssid", snd->ssid, true);
		pb_obj_add_str(e, "key", snd->key, true);
		json_object_object_add(e, "frequency_mhz",
			json_object_new_int64((int64_t)snd->frequency_mhz));
		pb_obj_add_str(e, "sta_mac", snd->sta_mac, true);
		pb_obj_add_str(e, "target_sta_mac", snd->target_sta_mac, true);
		pb_obj_add_str(e, "band", snd->band, true);
		json_object_array_add(arr, e);
	}
	json_object_object_add(root, "sounding", arr);
	arr = json_object_new_array();
	for (pb_size_t i = 0; i < m->blacklist_count; i++) {
		json_object *e = json_object_new_object();
		pb_obj_add_str(e, "mac", m->blacklist[i].mac, true);
		json_object_array_add(arr, e);
	}
	json_object_object_add(root, "blacklist", arr);
	arr = json_object_new_array();
	for (pb_size_t i = 0; i < m->client_actions_count; i++) {
		json_object *e = json_object_new_object();
		pb_obj_add_str(e, "mac", m->client_actions[i].mac, true);
		pb_obj_add_str(e, "action", m->client_actions[i].action, true);
		json_object_object_add(e, "seq", json_object_new_int64((int64_t)m->client_actions[i].seq));
		json_object_array_add(arr, e);
	}
	json_object_object_add(root, "client_actions", arr);
	arr = json_object_new_array();
	for (pb_size_t i = 0; i < m->authorize_count; i++) {
		json_object *e = json_object_new_object();
		pb_obj_add_str(e, "mac", m->authorize[i].mac, true);
		pb_obj_add_str(e, "method", m->authorize[i].method, true);
		json_object_array_add(arr, e);
	}
	json_object_object_add(root, "authorize", arr);
	arr = json_object_new_array();
	for (pb_size_t i = 0; i < m->pmksa_count; i++) {
		const wavetail_PmksaInfo *pm = &m->pmksa[i];
		json_object *e = json_object_new_object();
		pb_obj_add_str(e, "iface", pm->iface, true);
		pb_obj_add_str(e, "mac", pm->mac, true);
		char pmk[65], pmkid[33];
		if (pm->pmk.size == 32 && hex_encode(pm->pmk.bytes, 32, pmk, sizeof(pmk)) >= 0)
			json_object_object_add(e, "pmk", json_object_new_string(pmk));
		if (pm->pmkid.size == 16 && hex_encode(pm->pmkid.bytes, 16, pmkid, sizeof(pmkid)) >= 0)
			json_object_object_add(e, "pmkid", json_object_new_string(pmkid));
		json_object_object_add(e, "akmp", json_object_new_int((int)pm->akmp));
		json_object_object_add(e, "expires_s", json_object_new_int((int)pm->expires_s));
		json_object_array_add(arr, e);
	}
	json_object_object_add(root, "pmksa", arr);
	return root;
}

static void poll_desired(void)
{
	static bool profile_hash_loaded;
	if (!g_cfg.controller_count)
		return;
	if (!profile_hash_loaded) {
		profile_hash_loaded = true;
		g_last_profile_hash = read_profile_hash();
	}
	for (int i = 0; i < g_cfg.controller_count; i++) {
		wavetail_DesiredState *req = calloc(1, sizeof(*req));
		wavetail_DesiredState *resp = calloc(1, sizeof(*resp));
		if (!req || !resp) {
			free(req);
			free(resp);
			continue;
		}
		bool got = bus_sync_request(i, "GET", "/v1/agent/desired",
					    req, wavetail_DesiredState_fields,
					    resp, wavetail_DesiredState_fields);
		free(req);
		if (!got) {
			free(resp);
			fprintf(stderr, "desired GET failed: %s\n", g_cfg.controllers[i]);
			continue;
		}
		json_object *droot = desired_pb_to_json(resp);
		free(resp);
		if (!droot)
			continue;
		const char *jstr = json_object_to_json_string_ext(droot, JSON_C_TO_STRING_PLAIN);
		char *body = jstr ? strdup(jstr) : NULL;
		json_object_put(droot);
		if (!body)
			continue;
		uint64_t hash = desired_profile_hash(body);
		if (g_cfg.apply_profile) {
			json_object *desired = json_tokener_parse(body);
			if (!desired || apply_transport(desired)) {
				fprintf(stderr, "tunnel protection setup failed; will retry\n");
				if (desired) {
					apply_desired_ops(desired);
					apply_desired_acl_nft(desired);
					run_blacklist(desired);
					run_client_actions(desired);
				}
				json_object_put(desired);
				free(body);
				return;
			}
			json_object_put(desired);
		}
		if (!g_profile_checked && hash == g_last_profile_hash &&
		    profile_runtime_matches()) {
			g_profile_checked = true;
			g_bss_map_ready = true;
			populate_keyed_map_from_runtime();
		}
		if (g_profile_checked && hash == g_last_profile_hash) {
			/* Controllers persist and peer-sync these maps, but an
			 * update missed while a controller was down would stay
			 * stale; re-post them idempotently on every desired poll. */
			post_keyed_and_bss_lists();
			if (!g_tunnel_ready && g_active_tunnel_mode[0])
				reassert_tunnel_mode();
			/* Authorize actions ride every desired poll so a
			 * controller-side M3 completion reaches the AP fast
			 * even when nothing else in the desired state changed. */
			run_authorize(body);
			run_pmksa(body);
			json_object *root = json_tokener_parse(body);
			if (root) {
				apply_controller_uplinks(root);
				apply_desired_beacon_policy(root);
				apply_desired_neighbors(root);
				sounding_apply(root);
				apply_desired_ops(root);
				apply_desired_mdns_policy(root);
				apply_desired_acl_nft(root);
				run_blacklist(root);
				run_client_actions(root);
				run_loc_req(root);
				run_btm(root);
				json_object_put(root);
			}
			free(body);
			return;
		}
		run_authorize(body);
		run_pmksa(body);
		json_object *root = json_tokener_parse(body);
		free(body);
		if (!root)
			return;
		apply_controller_uplinks(root);
		apply_desired_beacon_policy(root);
		apply_desired_neighbors(root);
		sounding_apply(root);
		apply_desired_ops(root);
		apply_desired_mdns_policy(root);
		apply_desired_acl_nft(root);
		run_blacklist(root);
		run_client_actions(root);
		run_loc_req(root);
		run_btm(root);
		if (!g_cfg.apply_profile) {
			g_last_profile_hash = hash;
			g_profile_checked = true;
			write_profile_hash(hash);
			json_object_put(root);
			return;
		}
		/* Desired state: "profiles" array of per-interface resolved
		 * profiles. The tunnel mode is taken from the first profile that
		 * declares one (per-AP tunnel; per-SSID tunnels are future work). */
		json_object *profiles_arr = NULL;
		bool have_profiles = json_object_object_get_ex(root, "profiles", &profiles_arr) &&
				     json_object_get_type(profiles_arr) == json_type_array;
		json_object *vlans_obj = NULL;
		bool have_vlans = json_object_object_get_ex(root, "vlans", &vlans_obj) &&
				  json_object_get_type(vlans_obj) == json_type_object &&
				  json_object_object_length(vlans_obj) > 0;
		int rc = 0;
		g_bss_map_ready = false;
		/* One tunnel per AP today; pick the most demanding mode among
		 * the AP's profiles so security is never silently downgraded:
		 * ipsec > gre-raw-crypted > vxlan > gre-decrypted > local-breakout. */
		int best_rank = -1;
		static const char *const rank_names[] = { "local-breakout", "vxlan", "gre-decrypted", "gre-raw-crypted" };
		char mode[32] = "";
		if (have_profiles && have_vlans) {
			rc = apply_profiles_multi(root, profiles_arr, vlans_obj);
			snprintf(mode, sizeof(mode), "multi");
		} else if (have_profiles && json_object_array_length(profiles_arr) > 0) {
			size_t n = json_object_array_length(profiles_arr);
			for (size_t i = 0; i < n; i++) {
				json_object *pf = json_object_array_get_idx(profiles_arr, i);
				if (!pf || json_object_get_type(pf) != json_type_object)
					continue;
				const char *ifaces = json_get_string(pf, "ifaces");
				const char *ssid = json_get_string(pf, "ssid");
				const char *encryption = json_get_string(pf, "encryption");
				const char *key = json_get_string(pf, "key");
				const char *country = json_get_string(pf, "country");
				bool enabled = true;
				json_object *en = NULL;
				if (json_object_object_get_ex(pf, "enabled", &en))
					enabled = json_object_get_boolean(en);
				int one = apply_profile(ifaces ? ifaces : "", ssid ? ssid : "",
						       encryption ? encryption : "wpa2-psk", key ? key : "",
						       country, enabled, pf);
				apply_radio_opts(ifaces ? ifaces : "", pf);
				if (one != 0)
					rc = one;
				const char *tm = canonical_tunnel_mode(json_get_string(pf, "tunnel_mode"));
				if (tm && *tm) {
					int r = -1;
					for (int ri = 0; ri < 4; ri++)
						if (strcmp(rank_names[ri], tm) == 0) { r = ri; break; }
					if (r < 0) r = 0; /* unknown → local-breakout */
					if (r > best_rank) {
						best_rank = r;
						copy_str(mode, sizeof(mode), rank_names[r]);
					}
				}
			}
			if (rc == 0)
				g_bss_map_ready = true;
		} else if (!have_vlans) {
			/* No VLANs to apply: keep tunnels/BSSes as-is. */
			g_bss_map_ready = true;
			sounding_apply(root);
			json_object_put(root);
			return;
		}
		/* wifi reconf / profile apply can recreate hostapd BSS objects and
		 * clear their neighbor DBs; force a fresh rrm_nr_set next poll. */
		if (rc == 0)
			g_neighbor_db_applied_n = 0;
		// Generic extra UCI settings from desired state
		json_object *uarr = NULL;
		if (json_object_object_get_ex(root, "uci", &uarr) &&
		    json_object_get_type(uarr) == json_type_object) {
			json_object_object_foreach(uarr, ukey, uval) {
				const char *uv = json_object_get_string(uval);
				if (ukey && uval && json_object_get_type(uval) == json_type_string)
					apply_uci_setting(ukey, uv);
			}
		}
		// Rate policy per band
		json_object *mr2 = NULL, *mr5 = NULL;
		if (json_object_object_get_ex(root, "min_rate_2g", &mr2) &&
		    json_object_get_type(mr2) == json_type_int)
			apply_min_rate("2g", json_object_get_int(mr2));
		if (json_object_object_get_ex(root, "min_rate_5g", &mr5) &&
		    json_object_get_type(mr5) == json_type_int)
			apply_min_rate("5g", json_object_get_int(mr5));

		// Underlay MTU (worst-case: IPsec + VXLAN over IPv6 + VLAN tag)
		json_object *jmtu = NULL;
		if (json_object_object_get_ex(root, "mtu", &jmtu) &&
		    json_object_get_type(jmtu) == json_type_int)
			apply_mtu(json_object_get_int(jmtu));

		bool tunnel_ok = true;
		if (rc == 0 && mode[0]) {
			if (apply_tunnel_mode(mode) != 0) {
				tunnel_ok = false;
				fprintf(stderr, "tunnel setup failed for %s; will retry\n", mode);
			}
		}
		/* wifi reconf restarted hostapd and dropped its RAM ban list and
		 * neighbor DBs; reapply both once the new BSS objects are up. */
		run_blacklist(root);
		ensure_policy_ifaces();
		apply_desired_neighbors(root);
		sounding_apply(root);
		json_object_put(root);
		if (rc == 0 && tunnel_ok && g_bss_map_ready) {
			g_last_profile_hash = hash;
			g_profile_checked = true;
			write_profile_hash(hash);
		}
		return;
	}
}

static void policy_tick(struct uloop_timeout *timer);

static void poll_clients(void)
{
	if (!g_ubus || !g_cfg.beacon_policy_enabled)
		return;
	struct lookup_ctx lc = {0};
	if (ubus_lookup(g_ubus, NULL, lookup_cb, &lc) < 0)
		return;
	/* The lookup callback only knows id+name (it memsets the rest).
	 * Merge by name so the cached BSS identity (bssid/ssid/
	 * op_class/channel — read by the inventory report, the steer
	 * path and the controller's channel fill) survives the 30s
	 * refresh. */
	iface_cache_merge(g_ifaces, &g_iface_count, lc.ifaces, lc.count);
	prune_clients(time(NULL));
	for (int i = 0; i < g_iface_count; i++) {
		struct status_ctx sc = {0};
		ubus_invoke(g_ubus, g_ifaces[i].id, "get_status", NULL, status_cb, &sc, 150);
		struct clients_ctx cc = {
			.iface = g_ifaces[i].name,
			.bssid = sc.bssid,
			.ssid = sc.ssid,
			.op_class = sc.op_class,
			.channel = sc.channel,
		};
		/* Cache the BSS identity for the inventory report (11k neighbors). */
		copy_str(g_ifaces[i].bssid, sizeof(g_ifaces[i].bssid), sc.bssid);
		copy_str(g_ifaces[i].ssid, sizeof(g_ifaces[i].ssid), sc.ssid);
		g_ifaces[i].op_class = sc.op_class;
		g_ifaces[i].channel = sc.channel;
		ubus_invoke(g_ubus, g_ifaces[i].id, "get_clients", NULL, clients_cb, &cc, 150);
	}
}

static void client_poll_tick(struct uloop_timeout *timer)
{
	poll_clients();
	uloop_timeout_set(timer, 30000);
}

static void policy_tick(struct uloop_timeout *timer)
{
	flush_beacon_obs();
	flush_fp_events();
	uloop_timeout_set(timer, 500);
}

static void bfd_timer_cb(struct uloop_timeout *timer)
{
	bfd_report_pending();
	uloop_timeout_set(timer, 1000);
}

void lb_proxy_tick(void);

static void lb_timer_cb(struct uloop_timeout *timer)
{
	lb_proxy_tick();
	uloop_timeout_set(timer, 1000);
}

static void desired_timer_cb(struct uloop_timeout *timer)
{
	static int reassert_counter;
	poll_desired();
	poll_bindings();
	poll_eapol();
	// Every 10th poll (~5 min): idempotently re-assert the tunnel config
	// so bridge membership survives netifd device rebuilds.
	if (++reassert_counter >= 10) {
		reassert_counter = 0;
		reassert_tunnel_mode();
		report_ap_info();
	}
	// BSS inventory for 11k neighbor reports (change-detected).
	maybe_report_bss_inventory();
	// If a client just associated, flush bindings on a short timer so the
	// controller learns the new STA within ~2s instead of 30s.
	if (g_bindings_dirty) {
		g_bindings_dirty = 0;
		uloop_timeout_set(&bindings_fast_timer, 2000);
	}
	int interval = g_cfg.poll_interval_s > 0 ? g_cfg.poll_interval_s : 30;
	uloop_timeout_set(timer, interval * 1000);
}


/* Report hardware/radio inventory to the controller. Inventory belongs to
 * the agent (not Ansible); the helper emits the ap_info JSON from sysfs/UCI/iw. */
static void report_ap_info(void)
{
	if (!g_cfg.controller_count) return;
	FILE *p = popen("/usr/sbin/wavetail-ap-info 2>/dev/null", "r");
	if (!p) return;
	static char buf[131072];
	size_t n = fread(buf, 1, sizeof(buf) - 1, p);
	pclose(p);
	if (n == 0) return;
	buf[n] = 0;
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t')) buf[--n] = 0;
	if (n < 2 || buf[0] != '{') return;
	json_object *root = json_tokener_parse(buf);
	if (!root)
		return;
	wavetail_ApInfoReport *msg = calloc(1, sizeof(*msg));
	if (!msg) {
		json_object_put(root);
		return;
	}
	const char *v = json_get_string(root, "model");
	if (v) copy_str(msg->model, sizeof(msg->model), v);
	v = json_get_string(root, "board");
	if (v) copy_str(msg->board, sizeof(msg->board), v);
	v = json_get_string(root, "target");
	if (v) copy_str(msg->target, sizeof(msg->target), v);
	v = json_get_string(root, "arch");
	if (v) copy_str(msg->arch, sizeof(msg->arch), v);
	json_object *o = NULL;
	if (json_object_object_get_ex(root, "mem_kb", &o) && o)
		msg->mem_kb = (uint64_t)json_object_get_int64(o);
	if (json_object_object_get_ex(root, "floorplan_assigned", &o) && o)
		msg->floorplan_assigned = json_object_get_boolean(o) != 0;
	json_object *radios = NULL;
	if (json_object_object_get_ex(root, "radios", &radios) &&
	    json_object_get_type(radios) == json_type_array) {
		size_t nr = json_object_array_length(radios);
		for (size_t i = 0; i < nr &&
		     msg->radios_count < (pb_size_t)(sizeof(msg->radios) / sizeof(msg->radios[0])); i++) {
			json_object *r = json_object_array_get_idx(radios, i);
			if (!r || json_object_get_type(r) != json_type_object)
				continue;
			wavetail_ApInfoRadio *out = &msg->radios[msg->radios_count++];
			if ((v = json_get_string(r, "phy"))) copy_str(out->phy, sizeof(out->phy), v);
			if ((v = json_get_string(r, "driver"))) copy_str(out->driver, sizeof(out->driver), v);
			if ((v = json_get_string(r, "device"))) copy_str(out->device, sizeof(out->device), v);
			if ((v = json_get_string(r, "uci_section"))) copy_str(out->uci_section, sizeof(out->uci_section), v);
			if ((v = json_get_string(r, "band"))) copy_str(out->band, sizeof(out->band), v);
			if ((v = json_get_string(r, "channel_mhz"))) copy_str(out->channel_mhz, sizeof(out->channel_mhz), v);
			if ((v = json_get_string(r, "width_mhz"))) copy_str(out->width_mhz, sizeof(out->width_mhz), v);
			json_object *ifaces = NULL;
			if (json_object_object_get_ex(r, "ifaces", &ifaces) &&
			    json_object_get_type(ifaces) == json_type_array) {
				size_t ni = json_object_array_length(ifaces);
				for (size_t j = 0; j < ni &&
				     out->ifaces_count < (pb_size_t)(sizeof(out->ifaces) / sizeof(out->ifaces[0])); j++) {
					json_object *it = json_object_array_get_idx(ifaces, j);
					if (!it || json_object_get_type(it) != json_type_object)
						continue;
					wavetail_ApInfoIface *io = &out->ifaces[out->ifaces_count++];
					if ((v = json_get_string(it, "iface"))) copy_str(io->iface, sizeof(io->iface), v);
					if ((v = json_get_string(it, "ssid"))) copy_str(io->ssid, sizeof(io->ssid), v);
					if ((v = json_get_string(it, "encryption"))) copy_str(io->encryption, sizeof(io->encryption), v);
					if ((v = json_get_string(it, "disabled"))) copy_str(io->disabled, sizeof(io->disabled), v);
				}
			}
		}
	}
	json_object_put(root);
	for (int i = 0; i < g_cfg.controller_count; i++)
		agent_bus_request_pb_to(i, "POST", "/v1/agent/ap-info", msg,
					wavetail_ApInfoReport_fields, NULL, NULL);
	free(msg);
}

/* Report one compact CSI/CFR phase observation from the capture worker. */
static void bearing_report_cb(const struct bearing_capture_result *r)
{
	if (!r || !g_cfg.controller_count)
		return;
	wavetail_BearingReport msg = wavetail_BearingReport_init_zero;
	copy_str(msg.iface, sizeof(msg.iface), r->iface);
	copy_str(msg.client, sizeof(msg.client), r->mac);
	int count = (int)r->count;
	if (count > BEARING_CAPTURE_MAX_OBS)
		count = BEARING_CAPTURE_MAX_OBS;
	for (int i = 0; i < count &&
	     msg.bearings_count < (pb_size_t)(sizeof(msg.bearings) /
					      sizeof(msg.bearings[0])); i++) {
		const struct bearing_capture_obs *src = &r->obs[i];
		wavetail_BearingObs *o = &msg.bearings[msg.bearings_count++];
		copy_str(o->bssid, sizeof(o->bssid), r->bssid);
		o->phase_mdeg = src->phase_mdeg;
		o->sigma_mdeg = src->sigma_mdeg;
		o->frequency_mhz = src->freq_mhz;
		copy_str(o->method, sizeof(o->method), src->method);
	}
	if (!msg.bearings_count)
		return;
	for (int c = 0; c < g_cfg.controller_count; c++)
		agent_bus_request_pb_to(c, "POST", "/v1/agent/bearing-report",
					&msg, wavetail_BearingReport_fields,
					NULL, NULL);
}

static bool iface_phy_name(const char *iface, char *out, size_t out_sz)
{
	char path[160], buf[256];
	snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211", iface);
	ssize_t n = readlink(path, buf, sizeof(buf) - 1);
	if (n <= 0)
		return false;
	buf[n] = 0;
	const char *base = strrchr(buf, '/');
	base = base ? base + 1 : buf;
	if (!*base)
		return false;
	copy_str(out, out_sz, base);
	return true;
}

/* Bounded background CSI sweep: weak clients get a multi-entry MAC filter
 * whitelist at most once every 30 s; when the weak list is empty, rotate one
 * short unfiltered capture per radio per second so any transmitting client
 * heard by the AP can contribute a bearing. On-demand locate requests are
 * queued immediately and preempt this sweep via bearing_capture_busy(). */
static void bearing_bg_tick(struct uloop_timeout *timer)
{
	uloop_timeout_set(timer, 1000);
	if (bearing_capture_busy() || g_iface_count <= 0)
		return;
	if (access("/sys/module/mt7915e", F_OK) != 0 &&
	    access("/sys/module/mt7996e", F_OK) != 0)
		return;
	time_t now = time(NULL);
	const char *target_macs[BEARING_CAPTURE_MAX_TARGETS];
	char target_buf[BEARING_CAPTURE_MAX_TARGETS][18];
	int ntargets = 0;
	const struct iface_entry *iface_e = NULL;
	for (int i = 0; i < g_client_count &&
	     ntargets < BEARING_CAPTURE_MAX_TARGETS; i++) {
		struct client_state *c = &g_clients[i];
		if (!c->weak || !c->iface[0] || now < c->locate_after)
			continue;
		if (!c->last_seen || now - c->last_seen > 90)
			continue;
		if (!iface_e) {
			for (int j = 0; j < g_iface_count; j++) {
				if (!strcmp(g_ifaces[j].name, c->iface) &&
				    g_ifaces[j].bssid[0] &&
				    g_ifaces[j].channel &&
				    g_ifaces[j].op_class) {
					iface_e = &g_ifaces[j];
					break;
				}
			}
			if (!iface_e)
				continue;
		} else if (strcmp(c->iface, iface_e->name)) {
			continue;
		}
		copy_str(target_buf[ntargets], sizeof(target_buf[ntargets]),
			 c->mac);
		target_macs[ntargets] = target_buf[ntargets];
		ntargets++;
	}
	if (iface_e && ntargets > 0) {
		if (bearing_capture_background_request(
			    iface_e->name, iface_e->bssid, iface_e->op_class,
			    iface_e->channel, target_macs, ntargets)) {
			for (int i = 0; i < g_client_count; i++) {
				if (g_clients[i].weak &&
				    !strcmp(g_clients[i].iface, iface_e->name))
					g_clients[i].locate_after = now + 30;
			}
		}
		return;
	}
	static int rr;
	struct {
		const struct iface_entry *e;
		char phy[32];
	} reps[4];
	int nreps = 0;
	for (int i = 0; i < g_iface_count && nreps < 4; i++) {
		const struct iface_entry *e = &g_ifaces[i];
		if (!e->bssid[0] || !e->channel || !e->op_class)
			continue;
		char phy[32];
		if (!iface_phy_name(e->name, phy, sizeof(phy)))
			continue;
		bool dup = false;
		for (int j = 0; j < nreps; j++) {
			if (!strcmp(reps[j].phy, phy)) {
				dup = true;
				break;
			}
		}
		if (dup)
			continue;
		reps[nreps].e = e;
		copy_str(reps[nreps].phy, sizeof(reps[nreps].phy), phy);
		nreps++;
	}
	if (!nreps)
		return;
	const struct iface_entry *e = reps[rr++ % nreps].e;
	bearing_capture_background_request(e->name, e->bssid,
					   e->op_class, e->channel, NULL, 0);
}

/* ---- pstore crash-log upload ----
 * After a panic the kernel leaves dmesg-ramoops-* in /sys/fs/pstore. The
 * logd ring dies with the box, so those lines NEVER reach the OTLP logs
 * pipeline. Upload them into the state store (user field per AP, 7-day
 * TTL) at boot, then clear pstore so the next panic starts clean. */
static void upload_pstore(void)
{
	DIR *d = opendir("/sys/fs/pstore");
	if (!d) return;
	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (strncmp(e->d_name, "dmesg-ramoops", 13) != 0) continue;
		char path[300];
		snprintf(path, sizeof(path), "/sys/fs/pstore/%s", e->d_name);
		FILE *f = fopen(path, "rb");
		if (!f) continue;
		static char raw[256 * 1024];
		size_t n = fread(raw, 1, sizeof(raw) - 1, f);
		fclose(f);
		if (n == 0) continue;
		raw[n] = 0;
		wavetail_StateSetRequest *msg = calloc(1, sizeof(*msg));
		if (!msg) continue;
		snprintf(msg->client, sizeof(msg->client), "ap:%s",
			 g_cfg.hostname ? g_cfg.hostname : agent_ap_name());
		snprintf(msg->field, sizeof(msg->field), "pstore");
		copy_str(msg->value, sizeof(msg->value), raw);
		msg->ttl_ms = 604800000ULL;
		for (int i = 0; i < g_cfg.controller_count; i++) {
			if (bus_sync_request(i, "POST", "/v1/state/set",
					     msg, wavetail_StateSetRequest_fields,
					     NULL, NULL)) {
				fprintf(stderr, "pstore uploaded %s (%zu bytes)\n", e->d_name, n);
				char del[320];
				snprintf(del, sizeof(del), "rm -f %s", path);
				system(del);
				break;
			}
		}
		free(msg);
	}
	closedir(d);
}

/* Graceful-shutdown path: mark every BFD session AdminDown and send a
 * final control packet, then stop the loop. Runs from the signal handler
 * context via uloop's safe pattern: only set a flag, the uloop end callback
 * does the network work. */
static struct uloop_timeout g_shutdown_timer;
static void bfd_shutdown_cb(int sig)
{
	(void)sig;
	g_shutdown_timer.cb = bfd_shutdown_exec;
	uloop_timeout_set(&g_shutdown_timer, 1);
}

static void bfd_shutdown_exec(struct uloop_timeout *t)
{
	(void)t;
	pthread_mutex_lock(&g_bfd_lock);
	for (int i = 0; i < g_bfd_count; i++) {
		struct bfd_session *s = &g_bfd[i];
		if (s->local_state == BFD_STATE_ADMIN_DOWN)
			continue;
		char ip[INET6_ADDRSTRLEN];
		bfd_peer_string(s, ip, sizeof(ip));
		fprintf(stderr, "bfd peer %s state %s -> AdminDown (shutdown)\n",
			ip, bfd_state_name(s->local_state));
		s->local_state = BFD_STATE_ADMIN_DOWN;
	}
	/* One pass of explicit AdminDown sends (final=1), bypassing the
	 * state machine: peers must learn we are intentionally leaving. */
	for (int i = 0; i < g_bfd_count; i++)
		bfd_send_admin_down(&g_bfd[i]);
	l2tun_peers_admin_down();
	pthread_mutex_unlock(&g_bfd_lock);
	sounding_shutdown();
	uloop_end();
}

/* Send a single AdminDown packet with the Final bit set. */
static void bfd_send_admin_down(struct bfd_session *s)
{
	uint8_t pkt[24];
	bfd_pkt_encode(pkt, BFD_STATE_ADMIN_DOWN, true, s->local_disc, s->remote_disc,
		       3, 0, 0);
	int fd = s->family == AF_INET6 ? g_bfd_fd6 : g_bfd_fd4;
	if (fd >= 0)
		sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&s->peer, s->peerlen);
}

/* Flip every l2tun peer to inactive so the controllers rehash clients the
 * moment we exit instead of after their detect timers. */
static void l2tun_peers_admin_down(void)
{
	for (int i = 0; i < g_bfd_count; i++) {
		char ip[INET6_ADDRSTRLEN];
		bfd_peer_string(&g_bfd[i], ip, sizeof(ip));
		l2tun_update_peer_active(ip, false);
	}
}

static char *g_ops_report;
static pthread_mutex_t g_ops_report_lock = PTHREAD_MUTEX_INITIALIZER;

static void *ops_worker_main(void *arg)
{
	char host[128];
	copy_str(host, sizeof(host), (const char *)arg);
	free(arg);
	for (;;) {
		struct timespec ts = { .tv_sec = 15 };
		nanosleep(&ts, NULL);
		char *json = ops_probe_collect_json(host);
		if (json) {
			pthread_mutex_lock(&g_ops_report_lock);
			free(g_ops_report);
			g_ops_report = json;
			pthread_mutex_unlock(&g_ops_report_lock);
		}
		ts.tv_sec = 60;
		nanosleep(&ts, NULL);
	}
	return NULL;
}

static void ops_post_cb(struct uloop_timeout *timer)
{
	char *json = NULL;
	pthread_mutex_lock(&g_ops_report_lock);
	json = g_ops_report;
	g_ops_report = NULL;
	pthread_mutex_unlock(&g_ops_report_lock);
	if (json) {
		json_object *root = json_tokener_parse(json);
		if (root) {
			wavetail_OpsReport *msg = calloc(1, sizeof(*msg));
			if (msg) {
				const char *v = json_get_string(root, "lldp_frame");
				if (v) {
					int l = hex_to_bytes(v, msg->lldp_frame.bytes, sizeof(msg->lldp_frame.bytes));
					if (l > 0) msg->lldp_frame.size = (pb_size_t)l;
				}
				json_object *o = NULL;
				if (json_object_object_get_ex(root, "link", &o) && o &&
				    json_object_get_type(o) == json_type_object) {
					msg->has_link = true;
					if ((v = json_get_string(o, "iface")))
						copy_str(msg->link.iface, sizeof(msg->link.iface), v);
					msg->link.carrier = json_get_bool_or(o, "carrier", false);
					json_object *n = NULL;
					if (json_object_object_get_ex(o, "speed_mbps", &n) && n)
						msg->link.speed_mbps = (uint32_t)json_object_get_int64(n);
					if (json_object_object_get_ex(o, "mtu", &n) && n)
						msg->link.mtu = (uint32_t)json_object_get_int64(n);
				}
				if (json_object_object_get_ex(root, "mtu_path", &o) && o) {
					msg->has_mtu_path = true;
					msg->mtu_path = (uint32_t)json_object_get_int64(o);
				}
				if (json_object_object_get_ex(root, "mtu_expected", &o) && o) {
					msg->has_mtu_expected = true;
					msg->mtu_expected = (uint32_t)json_object_get_int64(o);
				}
				json_object *probes = NULL;
				if (json_object_object_get_ex(root, "probes", &probes) &&
				    json_object_get_type(probes) == json_type_array) {
					size_t np = json_object_array_length(probes);
					for (size_t i = 0; i < np &&
					     msg->probes_count < (pb_size_t)(sizeof(msg->probes) / sizeof(msg->probes[0])); i++) {
						json_object *p = json_object_array_get_idx(probes, i);
						if (!p || json_object_get_type(p) != json_type_object)
							continue;
						wavetail_OpsProbe *out = &msg->probes[msg->probes_count++];
						json_object *n = NULL;
						if (json_object_object_get_ex(p, "vlan", &n) && n)
							out->vlan = (uint32_t)json_object_get_int64(n);
						if ((v = json_get_string(p, "probe")))
							copy_str(out->probe, sizeof(out->probe), v);
						out->ok = json_get_bool_or(p, "ok", false);
						if (json_object_object_get_ex(p, "latency_ms", &n) && n) {
							out->has_latency_ms = true;
							out->latency_ms = (uint64_t)json_object_get_int64(n);
						}
						if ((v = json_get_string(p, "detail")))
							copy_str(out->detail, sizeof(out->detail), v);
						if ((v = json_get_string(p, "offered_ip")))
							copy_str(out->offered_ip, sizeof(out->offered_ip), v);
						if ((v = json_get_string(p, "resolved_ip")))
							copy_str(out->resolved_ip, sizeof(out->resolved_ip), v);
						json_object *dns = NULL;
						if (json_object_object_get_ex(p, "dns_servers", &dns) &&
						    json_object_get_type(dns) == json_type_array) {
							size_t nd = json_object_array_length(dns);
							for (size_t j = 0; j < nd &&
							     out->dns_servers_count < (pb_size_t)(sizeof(out->dns_servers) / sizeof(out->dns_servers[0])); j++) {
								json_object *d = json_object_array_get_idx(dns, j);
								const char *s = d ? json_object_get_string(d) : NULL;
								if (s)
									copy_str(out->dns_servers[out->dns_servers_count++], 64, s);
							}
						}
					}
				}
				for (int i = 0; i < g_cfg.controller_count; i++)
					agent_bus_request_pb_to(i, "POST", "/v1/agent/ops", msg,
								wavetail_OpsReport_fields, NULL, NULL);
				free(msg);
			}
			json_object_put(root);
		}
		free(json);
	}
	uloop_timeout_set(timer, 1000);
}

int main(int argc, char **argv)
{
	const bool bench = argc >= 5 && !strcmp(argv[1], "--pmksa-bench");
	const char *config_path = bench ? argv[2] :
		((argc > 1) ? argv[1] : "/etc/wavetail/agent.conf");
	if (load_config(config_path, &g_cfg) < 0) {
		fprintf(stderr, "cannot read config %s\n", config_path);
		return 1;
	}
	init_boot_id();
	if (g_cfg.bus_port <= 0)
		g_cfg.bus_port = 7446;
	uloop_init();
	g_ubus = ubus_connect(NULL);
	if (!g_ubus) {
		fprintf(stderr, "ubus unavailable\n");
		return 1;
	}
	if (bench) {
		/* Measure the cache-miss key-service path from the AP:
		 * agent HTTPS lookup -> hostapd PMKSA install. Delete any
		 * existing PMKSA entry before each timed iteration so every
		 * sample is a real cache miss. */
		const char *iface = argv[3];
		const char *mac = argv[4];
		int iters = (argc > 5) ? atoi(argv[5]) : 10;
		if (!safe_ft_token(iface) || iters <= 0 || iters > 100) {
			fprintf(stderr, "usage: wavetail-agent --pmksa-bench <config> <iface> <mac> [iters]\n");
			return 2;
		}
		g_pmksa_n = 0;
		copy_str(g_pmksa_ifnames[g_pmksa_n++], sizeof(g_pmksa_ifnames[0]), iface);
		for (int i = 0; i < iters; i++) {
			pmksa_del(iface, mac);
			g_ondemand_pmksa_n = 0;
	g_ondemand_pending_n = 0;
			struct timespec t0, t1;
			clock_gettime(CLOCK_MONOTONIC, &t0);
			fetch_pmksa_on_demand(iface, mac);
			clock_gettime(CLOCK_MONOTONIC, &t1);
			double ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0
				+ (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
			printf("pmksa_bench iter=%d ok=%d total_ms=%.3f\n",
			       i, g_ondemand_pmksa_n > 0 ? 1 : 0, ms);
			fflush(stdout);
		}
		pmksa_del(iface, mac);
		return 0;
	}
	fprintf(stderr, "agent starting: controllers=%d bfd=%d\n",
		g_cfg.controller_count,
		g_cfg.bfd_enabled);
	/* The collector's endpoints follow the assigned controllers; rewrite
	 * (and restart it) only when the set actually changed. */
	sync_telemetry_conf();
	apply_flow_offloading();
	load_runtime_state();
	populate_keyed_map_from_runtime();
	ubus_add_uloop(g_ubus);
	memset(&g_sub, 0, sizeof(g_sub));
	g_sub.cb = notify_cb;
	g_sub.obj.name = "wavetail-agent";
	if (ubus_register_subscriber(g_ubus, &g_sub) < 0)
		fprintf(stderr, "failed to register ubus subscriber\n");
	memset(&g_obj_ev, 0, sizeof(g_obj_ev));
	g_obj_ev.cb = hostapd_sub_event_cb;
	if (ubus_register_event_handler(g_ubus, &g_obj_ev, "ubus.object.add") < 0)
		fprintf(stderr, "failed to register ubus object.add handler\n");
	if (ubus_register_event_handler(g_ubus, &g_obj_ev, "ubus.object.remove") < 0)
		fprintf(stderr, "failed to register ubus object.remove handler\n");
	hostapd_sub_rescan();

	/* Non-blocking mTLS agent bus to each controller. */
	agent_bus_set_push_handler(agent_push_cb);
	for (int i = 0; i < g_cfg.controller_count; i++) {
		char host[256];
		controller_host_from_url(g_cfg.controllers[i], host, sizeof(host));
		if (host[0])
			agent_bus_init_pool(i, host, g_cfg.bus_port, g_cfg.cert,
					    g_cfg.key, g_cfg.ca, agent_ap_name());
	}

	bfd_init();
	bearing_capture_init(bearing_report_cb);
	sounding_init();
	static struct uloop_timeout bearing_bg_timer;
	bearing_bg_timer.cb = bearing_bg_tick;
	uloop_timeout_set(&bearing_bg_timer, 1000);
	poll_eapol(); /* bind monitors only for raw BSSes with stations */
	eapol_idle_timer.cb = eapol_idle_cb;
	uloop_timeout_set(&eapol_idle_timer, 1000);
	static struct uloop_timeout desired_timer;
	desired_timer.cb = desired_timer_cb;
	uloop_timeout_set(&desired_timer, 5000);
	static struct uloop_timeout lb_timer;
	lb_timer.cb = lb_timer_cb;
	uloop_timeout_set(&lb_timer, 1000);
	static struct uloop_timeout bfd_timer;
	bfd_timer.cb = bfd_timer_cb;
	uloop_timeout_set(&bfd_timer, 100);
	static struct uloop_timeout timer;
	timer.cb = policy_tick;
	uloop_timeout_set(&timer, 5000);
	static struct uloop_timeout client_poll_timer;
	client_poll_timer.cb = client_poll_tick;
	uloop_timeout_set(&client_poll_timer, 5000);
	static struct uloop_timeout ops_timer;
	ops_timer.cb = ops_post_cb;
	uloop_timeout_set(&ops_timer, 1000);
	if (g_cfg.controller_count > 0) {
		char host[128];
		controller_host_from_url(g_cfg.controllers[0], host, sizeof(host));
		char *h = strdup(host);
		pthread_t ops_tid;
		if (h && pthread_create(&ops_tid, NULL, ops_worker_main, h) != 0)
			free(h);
		else if (h)
			pthread_detach(ops_tid);
	}
	/* Crash-log upload after the agent is fully up; every request is
	 * bounded (5s connect + 5s r/w) so a dead controller cannot wedge it. */
	upload_pstore();
	report_ap_info();
	/* Graceful shutdown: procd sends SIGTERM on stop/reboot. Tell every
	 * BFD peer we are going away (AdminDown, final bit) so the controllers
	 * fail over instantly instead of waiting out the detection timer —
	 * a stale Up would otherwise blackhole tunnel traffic until the
	 * detect window lapses. */
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = bfd_shutdown_cb;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	uloop_run();
	return 0;
}

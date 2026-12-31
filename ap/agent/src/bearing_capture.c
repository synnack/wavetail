/*
 * wavetail-agent - CSI/CFR bearing capture worker.
 *
 * Two capture frontends share one worker:
 *  - ath12k CFR: debugfs per-station cfr_capture + relayfs cfr_capture0.
 *    The CFR metadata already carries per-chain phase, RSSI and the peer
 *    MAC; we read the stream and extract chain_phase[0..1].
 *  - mt76 CSI: nl80211 vendor command MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL
 *    (0xc2), same protocol as mt76-vendor. Dumped records carry per-chain
 *    I/Q subcarriers; we pair RX chains and estimate the cross-chain phase.
 *    Connac3 (mt7996) and connac2 (mt7915/mt7986) have different attribute
 *    numbering and value widths; the layout is selected from the loaded
 *    driver module.
 *
 * Protocol references: IEEE 802.11-2020 §9.4.2.21.7 (measurement report
 * machinery used for locate), §19.3.11 (CSI feedback/beamforming), and
 * docs/spec/csi-cfr-bearing.md (observable, calibration and ambiguity
 * model), plus the ath12k CFR metadata layout in cfr_obs.h.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <libubox/uloop.h>
#include <unl.h>
#include <netlink/attr.h>
#include <netlink/msg.h>
#include <linux/nl80211.h>
#include <net/if.h>

#include "bearing_capture.h"
#include "bearing_obs.h"
#include "cfr_obs.h"

#define BEARING_QUEUE_MAX 16
#define BEARING_DEBUGFS_ROOT "/sys/kernel/debug/ieee80211"
#define BEARING_CFR_TIMEOUT_MS 1800
#define BEARING_CFR_MULTI_TIMEOUT_MS 300
#define BEARING_CFR_MULTI_BUDGET_MS 4000
#define BEARING_MT76_TIMEOUT_MS 1800
#define BEARING_BG_TIMEOUT_MS 400
#define BEARING_IDLE_COOLDOWN_MS 30000
#define BEARING_BG_MAX_CLIENTS 8
#define BEARING_BG_SEEN_MAX 32
#define BEARING_MT76_REQ_TIMEOUT_MS 500
#define BEARING_CFR_BUF_CAP (96u * 1024u)
/* ath12k debugfs station cfr_capture: enable bw period method (method 1 =
 * NULL frame with phase). Single-shot uses period 0 at 20 MHz. */
#define BEARING_CFR_STATION_ARM "1 0 0 1\n"
#define BEARING_CFR_STATION_DISARM "0\n"

struct bearing_req {
	char mac[18];
	char iface[64];
	char bssid[18];
	unsigned op_class;
	unsigned channel;
	unsigned frame_type;
	bool background;
	uint8_t n_macs;
	char macs[BEARING_CAPTURE_MAX_TARGETS][18];
};

static pthread_mutex_t g_q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_q_cond = PTHREAD_COND_INITIALIZER;
static struct bearing_req g_q[BEARING_QUEUE_MAX];
static int g_q_head, g_q_tail, g_q_count;
static bool g_worker_started;
static bool g_busy;
static int g_pipe[2] = { -1, -1 };
static struct uloop_fd g_pipe_fd;
static bearing_capture_report_cb g_report_cb;

static uint64_t monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void write_result(const struct bearing_capture_result *r)
{
	if (g_pipe[1] < 0 || !r)
		return;
	ssize_t n = write(g_pipe[1], r, sizeof(*r));
	if (n != (ssize_t)sizeof(*r))
		fprintf(stderr, "bearing: result pipe write failed (%zd)\n", n);
}

static void pipe_cb(struct uloop_fd *fd, unsigned events)
{
	(void)events;
	struct bearing_capture_result r;
	for (;;) {
		ssize_t n = read(fd->fd, &r, sizeof(r));
		if (n != (ssize_t)sizeof(r))
			break;
		if (g_report_cb)
			g_report_cb(&r);
	}
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* Strict canonical MAC parser: exactly aa:bb:cc:dd:ee:ff. */
static bool canonical_mac(const char *in, char out[18], uint8_t bytes[6])
{
	if (!in || strlen(in) != 17)
		return false;
	static const size_t colon_pos[5] = { 2, 5, 8, 11, 14 };
	for (size_t i = 0; i < 5; i++) {
		if (in[colon_pos[i]] != ':')
			return false;
	}
	for (size_t i = 0; i < 6; i++) {
		int hi = hex_nibble(in[i * 3]);
		int lo = hex_nibble(in[i * 3 + 1]);
		if (hi < 0 || lo < 0)
			return false;
		bytes[i] = (uint8_t)((hi << 4) | lo);
	}
	if (out)
		snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
			 bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
	return true;
}

static bool valid_iface(const char *s)
{
	if (!s || !*s || strlen(s) >= 64)
		return false;
	for (const char *p = s; *p; p++) {
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' ||
		      *p == '.' || *p == ':'))
			return false;
	}
	return true;
}

/* ---- ath12k CFR ---------------------------------------------------------- */

static bool dir_has_file(const char *dir, const char *name)
{
	char path[1024];
	snprintf(path, sizeof(path), "%s/%s", dir, name);
	return access(path, F_OK) == 0;
}

/* Locate the mac80211 debugfs phy that owns `iface`, plus the per-station
 * CFR capture knob when the station is associated. The ath12k_hw* pdevs are
 * symlinks shared by all radios on the same wiphy; the caller probes each
 * pdev because cfr_capture write validation identifies the owning radio. */
static bool find_ath12k_phy(const char *iface, const char *mac,
			    char *phy_path, size_t phy_len,
			    char *station_path, size_t station_len)
{
	DIR *root = opendir(BEARING_DEBUGFS_ROOT);
	if (!root)
		return false;
	bool found = false;
	struct dirent *e;
	while (!found && (e = readdir(root)) != NULL) {
		if (strncmp(e->d_name, "phy", 3) != 0)
			continue;
		char phy[320];
		snprintf(phy, sizeof(phy), "%s/%s", BEARING_DEBUGFS_ROOT, e->d_name);
		char netdev[512];
		snprintf(netdev, sizeof(netdev), "%s/netdev:%s", phy, iface);
		if (access(netdev, F_OK) != 0)
			continue; /* interface belongs to a different phy */
		snprintf(phy_path, phy_len, "%s", phy);
		char st[768];
		snprintf(st, sizeof(st), "%s/stations/%s/cfr_capture", netdev, mac);
		if (access(st, F_OK) == 0) {
			snprintf(station_path, station_len, "%s", st);
		} else {
			/* The target may be the peer of a managed STA vif on the
			 * same phy (active sounding / associated AP). Search every
			 * netdev on this phy for its station entry. */
			station_path[0] = '\0';
			DIR *nd = opendir(phy);
			if (nd) {
				struct dirent *ne;
				while ((ne = readdir(nd)) != NULL) {
					if (strncmp(ne->d_name, "netdev:", 7) != 0)
						continue;
					snprintf(st, sizeof(st),
						 "%s/%s/stations/%s/cfr_capture",
						 phy, ne->d_name, mac);
					if (access(st, F_OK) == 0) {
						snprintf(station_path, station_len,
							 "%s", st);
						break;
					}
				}
				closedir(nd);
			}
		}
		found = true;
	}
	closedir(root);
	return found;
}

static bool write_text(const char *path, const char *text)
{
	if (!path || !*path || !text)
		return false;
	int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return false;
	size_t len = strlen(text);
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, text + off, len - off);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		off += (size_t)n;
	}
	close(fd);
	return off == len;
}

static int capture_ath12k_cfr_pdev(const char *stream, const char *enable,
				   const char *station, const char *unassoc,
				   const char *canon, const uint8_t target[6],
				   uint64_t timeout_ms,
				   struct bearing_capture_result *out)
{
	bool station_set = false, unassoc_set = false;
	uint64_t deadline = monotonic_ms() + timeout_ms;
	if (!write_text(enable, "1\n"))
		return 0;
	for (int sample = 0; sample < BEARING_CAPTURE_MAX_OBS; sample++) {
		uint64_t now = monotonic_ms();
		if (now >= deadline)
			break;
		int fd = -1;
		bool got = false;
		if (station && *station) {
			station_set = true;
			if (!write_text(station, BEARING_CFR_STATION_ARM))
				goto disarm;
		} else if (unassoc && *unassoc) {
			unassoc_set = true;
			char cmd[64];
			snprintf(cmd, sizeof(cmd), "%s 1 0\n", canon);
			if (!write_text(unassoc, cmd))
				goto disarm;
		} else {
			break;
		}
		fd = open(stream, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
		if (fd < 0)
			goto disarm;
		static uint8_t buf[BEARING_CFR_BUF_CAP];
		size_t blen = 0;
		while (!got) {
			now = monotonic_ms();
			if (now >= deadline)
				break;
			struct pollfd pfd = { .fd = fd, .events = POLLIN };
			int pr = poll(&pfd, 1, (int)(deadline - now));
			if (pr > 0 && (pfd.revents & POLLIN)) {
				for (int reads = 0; reads < 64; reads++) {
					if (monotonic_ms() >= deadline)
						break;
					if (blen >= sizeof(buf))
						blen = 0;
					ssize_t n = read(fd, buf + blen, sizeof(buf) - blen);
					if (n <= 0)
						break;
					blen += (size_t)n;
					int32_t ph = 0;
					uint32_t sg = 0, fr = 0;
					if (cfr_obs_take_record(buf, &blen, sizeof(buf),
								target, &ph, &sg, &fr)) {
						struct bearing_capture_obs *o =
							&out->obs[out->count++];
						o->phase_mdeg = ph;
						o->sigma_mdeg = sg;
						o->freq_mhz = fr;
						snprintf(o->method, sizeof(o->method), "cfr");
						got = true;
						break;
					}
				}
			}
		}
disarm:
		if (fd >= 0)
			close(fd);
		if (station_set && !write_text(station, BEARING_CFR_STATION_DISARM)) {
			fprintf(stderr, "bearing: CFR station cleanup failed\n");
			break;
		}
		if (unassoc_set) {
			char cmd[64];
			snprintf(cmd, sizeof(cmd), "%s 0\n", canon);
			if (!write_text(unassoc, cmd)) {
				fprintf(stderr, "bearing: CFR unassoc cleanup failed\n");
				break;
			}
		}
		if (!got)
			break;
	}
	if (!write_text(enable, "0\n"))
		fprintf(stderr, "bearing: CFR enable cleanup failed\n");
	return out->count;
}

static int capture_ath12k_cfr(const char *iface, const char *mac,
			      uint64_t timeout_ms,
			      struct bearing_capture_result *out)
{
	char canon[18];
	uint8_t target[6];
	if (!canonical_mac(mac, canon, target))
		return 0;
	char phy[320] = "", station[768] = "";
	if (!find_ath12k_phy(iface, canon, phy, sizeof(phy),
			     station, sizeof(station)))
		return 0;
	DIR *pd = opendir(phy);
	if (!pd)
		return 0;
	struct dirent *pe;
	while (out->count == 0 && (pe = readdir(pd)) != NULL) {
		if (strncmp(pe->d_name, "ath12k", 6) != 0)
			continue;
		char pdev[640];
		snprintf(pdev, sizeof(pdev), "%s/%s", phy, pe->d_name);
		if (!dir_has_file(pdev, "cfr_capture0"))
			continue;
		char stream[768], enable[768], unassoc[768];
		snprintf(stream, sizeof(stream), "%s/cfr_capture0", pdev);
		snprintf(enable, sizeof(enable), "%s/enable_cfr", pdev);
		snprintf(unassoc, sizeof(unassoc), "%s/cfr_unassoc", pdev);
		if (access(enable, F_OK) != 0)
			continue;
		if (station[0]) {
			capture_ath12k_cfr_pdev(stream, enable, station, NULL,
						canon, target, timeout_ms, out);
		} else if (access(unassoc, F_OK) == 0) {
			capture_ath12k_cfr_pdev(stream, enable, NULL, unassoc,
						canon, target, timeout_ms, out);
		}
	}
	closedir(pd);
	return out->count;
}

/* ---- mt76 CSI (nl80211 vendor) ------------------------------------------ */

#define MTK_NL80211_VENDOR_ID 0x0ce7
#define MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL 0xc2

/* Common control attributes (both connac2 and connac3 layouts). */
enum {
	MTK_CSI_CTRL_UNSPEC,
	MTK_CSI_CTRL_CFG = 1,
	MTK_CSI_CTRL_CFG_MODE = 2,
	MTK_CSI_CTRL_CFG_TYPE = 3,
	MTK_CSI_CTRL_CFG_VAL1 = 4,
	MTK_CSI_CTRL_CFG_VAL2 = 5,
	MTK_CSI_CTRL_MAC_ADDR = 6,
	MTK_CSI_CTRL_ATTR_MAX = 11,
};

enum {
	MTK_CSI_DATA_UNSPEC,
	MTK_CSI_DATA_PAD,
	MTK_CSI_DATA_VER,
	MTK_CSI_DATA_TS,
	MTK_CSI_DATA_RSSI,
	MTK_CSI_DATA_SNR,
	MTK_CSI_DATA_BW,
	MTK_CSI_DATA_CH_IDX,
	MTK_CSI_DATA_TA,
	MTK_CSI_DATA_NUM,
	MTK_CSI_DATA_I,
	MTK_CSI_DATA_Q,
	MTK_CSI_DATA_INFO,
	MTK_CSI_DATA_RSVD1,
	MTK_CSI_DATA_RSVD2,
	MTK_CSI_DATA_RSVD3,
	MTK_CSI_DATA_RSVD4,
	MTK_CSI_DATA_TX_ANT,
	MTK_CSI_DATA_RX_ANT,
	MTK_CSI_DATA_MODE,
	MTK_CSI_DATA_CHAIN_INFO,
	MTK_CSI_DATA_MAX = MTK_CSI_DATA_CHAIN_INFO,
};

#define MT76_CSI_MAX_TONES 512
#define MT76_CSI_MAX_TARGET_RECS 8
#define MT76_CSI_MAX_RECS (BEARING_CAPTURE_MAX_TARGETS * MT76_CSI_MAX_TARGET_RECS)

/* MediaTek connac2 CSI control configuration types and values. The
 * firmware only emits CSI reports when a frame-type filter and event
 * output are configured; connac3 additionally accepts per-station MAC
 * filters. */
#define MT76_CSI_CFG_FRAME_TYPE 3
#define MT76_CSI_CFG_STA_FILTER 8
#define MT76_CSI_CFG_OUTPUT_EVENT 9

struct mt76_csi_layout {
	bool connac3;
	int attr_dump_num;
	int attr_data;
	bool val2_u8;
};

struct mt76_csi_rec {
	uint8_t ta[6];
	uint16_t tx_idx;
	uint16_t rx_idx;
	uint32_t ts;
	uint32_t chain_info;
	uint16_t data_num;
	int16_t i[MT76_CSI_MAX_TONES];
	int16_t q[MT76_CSI_MAX_TONES];
};

struct mt76_dump_ctx {
	struct unl *unl;
	const struct mt76_csi_layout *layout;
	uint8_t (*targets)[6];
	int ntargets;
	uint8_t target_counts[BEARING_CAPTURE_MAX_TARGETS];
	struct mt76_csi_rec recs[MT76_CSI_MAX_RECS];
	int n;
};

struct bg_seen_entry {
	uint8_t mac[6];
	uint64_t at_ms;
};

static struct bg_seen_entry g_bg_seen[BEARING_BG_SEEN_MAX];
static int g_bg_seen_n;
static int g_bg_seen_next;

static bool bg_seen_recent(const uint8_t mac[6], uint64_t now)
{
	for (int i = 0; i < g_bg_seen_n; i++) {
		if (memcmp(g_bg_seen[i].mac, mac, 6) == 0 &&
		    now - g_bg_seen[i].at_ms < BEARING_IDLE_COOLDOWN_MS)
			return true;
	}
	return false;
}

static void bg_seen_mark(const uint8_t mac[6], uint64_t now)
{
	for (int i = 0; i < g_bg_seen_n; i++) {
		if (memcmp(g_bg_seen[i].mac, mac, 6) == 0) {
			g_bg_seen[i].at_ms = now;
			return;
		}
	}
	int idx;
	if (g_bg_seen_n < BEARING_BG_SEEN_MAX) {
		idx = g_bg_seen_n++;
	} else {
		idx = g_bg_seen_next++ % BEARING_BG_SEEN_MAX;
	}
	memcpy(g_bg_seen[idx].mac, mac, 6);
	g_bg_seen[idx].at_ms = now;
}

static const struct nla_policy csi_ctrl_policy[MTK_CSI_CTRL_ATTR_MAX + 1] = {
	[MTK_CSI_CTRL_CFG] = { .type = NLA_NESTED },
};

static int mt76_nl_error_cb(struct sockaddr_nl *nla, struct nlmsgerr *err,
			    void *arg)
{
	(void)nla;
	int *ret = arg;
	*ret = err->error;
	return NL_SKIP;
}

static int mt76_nl_finish_cb(struct nl_msg *msg, void *arg)
{
	(void)msg;
	int *ret = arg;
	*ret = 0;
	return NL_SKIP;
}

static int mt76_nl_ack_cb(struct nl_msg *msg, void *arg)
{
	(void)msg;
	int *ret = arg;
	*ret = 0;
	return NL_STOP;
}

/* Bounded netlink request: libnl-tiny's unl_request() blocks forever when
 * the driver never replies. Poll the socket against an explicit deadline. */
static int mt76_request(struct unl *unl, struct nl_msg *msg,
			unl_cb handler, void *arg, int timeout_ms)
{
	struct nl_cb *cb = nl_cb_alloc(NL_CB_CUSTOM);
	if (!cb) {
		nlmsg_free(msg);
		return -ENOMEM;
	}
	int err = 1;
	nl_cb_err(cb, NL_CB_CUSTOM, mt76_nl_error_cb, &err);
	nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, mt76_nl_finish_cb, &err);
	nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, mt76_nl_ack_cb, &err);
	if (handler)
		nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, handler, arg);
	int ret = nl_send_auto_complete(unl->sock, msg);
	if (ret < 0) {
		err = ret;
		goto out;
	}
	uint64_t deadline = monotonic_ms() + (uint64_t)timeout_ms;
	while (err > 0) {
		uint64_t now = monotonic_ms();
		if (now >= deadline) {
			err = -ETIMEDOUT;
			break;
		}
		struct pollfd pfd = { .fd = unl->sock->s_fd, .events = POLLIN };
		int pr = poll(&pfd, 1, (int)(deadline - now));
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			err = -errno;
			break;
		}
		if (pr == 0) {
			err = -ETIMEDOUT;
			break;
		}
		if (!(pfd.revents & POLLIN)) {
			err = -EIO;
			break;
		}
		ret = nl_recvmsgs(unl->sock, cb);
		if (ret < 0 && ret != -EINTR && ret != -EAGAIN) {
			err = ret;
			break;
		}
	}
out:
	nlmsg_free(msg);
	nl_cb_put(cb);
	return err;
}

static int mt76_set_csi(struct unl *unl, int ifindex,
			const struct mt76_csi_layout *layout,
			uint8_t mode, uint8_t type, uint8_t v1, uint32_t v2,
			const uint8_t *mac, uint32_t sta_interval)
{
	struct nl_msg *msg = unl_genl_msg(unl, NL80211_CMD_VENDOR, false);
	if (!msg)
		return -1;
	if (nla_put_u32(msg, NL80211_ATTR_IFINDEX, (uint32_t)ifindex) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, MTK_NL80211_VENDOR_ID) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD,
			MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL)) {
		nlmsg_free(msg);
		return -1;
	}
	struct nlattr *data = nla_nest_start(msg,
					     NL80211_ATTR_VENDOR_DATA | NLA_F_NESTED);
	if (!data) {
		nlmsg_free(msg);
		return -1;
	}
	struct nlattr *cfg = nla_nest_start(msg, MTK_CSI_CTRL_CFG | NLA_F_NESTED);
	if (!cfg)
		goto fail;
	if (nla_put_u8(msg, MTK_CSI_CTRL_CFG_MODE, mode) ||
	    nla_put_u8(msg, MTK_CSI_CTRL_CFG_TYPE, type) ||
	    nla_put_u8(msg, MTK_CSI_CTRL_CFG_VAL1, v1))
		goto fail;
	if (layout->val2_u8) {
		if (nla_put_u8(msg, MTK_CSI_CTRL_CFG_VAL2, (uint8_t)v2))
			goto fail;
	} else if (nla_put_u32(msg, MTK_CSI_CTRL_CFG_VAL2, v2)) {
		goto fail;
	}
	nla_nest_end(msg, cfg);
	if (mac) {
		struct nlattr *ma = nla_nest_start(msg,
						   MTK_CSI_CTRL_MAC_ADDR | NLA_F_NESTED);
		if (!ma)
			goto fail;
		for (int i = 0; i < 6; i++)
			if (nla_put_u8(msg, i, mac[i]))
				goto fail;
		nla_nest_end(msg, ma);
	}
	if (sta_interval && !layout->connac3 &&
	    nla_put_u32(msg, 8, sta_interval)) /* STA_INTERVAL */
		goto fail;
	nla_nest_end(msg, data);
	return mt76_request(unl, msg, NULL, NULL, BEARING_MT76_REQ_TIMEOUT_MS);
fail:
	nlmsg_free(msg);
	return -1;
}

static int mt76_dump_cb(struct nl_msg *msg, void *arg)
{
	struct mt76_dump_ctx *ctx = arg;
	struct nlattr *attr = unl_find_attr(ctx->unl, msg, NL80211_ATTR_VENDOR_DATA);
	if (!attr)
		return NL_SKIP;
	struct nlattr *tb[MTK_CSI_CTRL_ATTR_MAX + 1] = {0};
	if (nla_parse_nested(tb, MTK_CSI_CTRL_ATTR_MAX, attr,
			     csi_ctrl_policy) != 0)
		return NL_SKIP;
	struct nlattr *data_attr = tb[ctx->layout->attr_data];
	if (!data_attr || ctx->n >= MT76_CSI_MAX_RECS)
		return NL_SKIP;
	uint32_t data_num = 0, ts = 0, chain_info = 0;
	uint16_t tx_idx = 0, rx_idx = 0;
	struct nlattr *cur;
	int rem;
	struct nlattr *ta_attr = NULL, *i_attr = NULL, *q_attr = NULL;
	nla_for_each_nested(cur, data_attr, rem) {
		int type = nla_type(cur);
		switch (type) {
		case MTK_CSI_DATA_TA:
			ta_attr = cur;
			break;
		case MTK_CSI_DATA_NUM:
			if (nla_len(cur) >= 4) {
				uint32_t dn = nla_get_u32(cur);
				if (dn == 0 || dn > MT76_CSI_MAX_TONES)
					return NL_SKIP;
				data_num = dn;
			}
			break;
		case MTK_CSI_DATA_I:
			i_attr = cur;
			break;
		case MTK_CSI_DATA_Q:
			q_attr = cur;
			break;
		case MTK_CSI_DATA_TS:
			if (nla_len(cur) >= 4)
				ts = nla_get_u32(cur);
			break;
		case MTK_CSI_DATA_TX_ANT:
			if (nla_len(cur) >= 2)
				tx_idx = nla_get_u16(cur);
			break;
		case MTK_CSI_DATA_RX_ANT:
			if (nla_len(cur) >= 2)
				rx_idx = nla_get_u16(cur);
			break;
		case MTK_CSI_DATA_CHAIN_INFO:
			if (nla_len(cur) >= 4)
				chain_info = nla_get_u32(cur);
			break;
		default:
			break;
		}
	}
	if (!ta_attr || !i_attr || !q_attr || data_num == 0 ||
	    data_num > MT76_CSI_MAX_TONES)
		return NL_SKIP;
	uint8_t ta[6];
	int idx = 0;
	nla_for_each_nested(cur, ta_attr, rem) {
		if (idx < 6 && nla_len(cur) >= 1)
			ta[idx++] = nla_get_u8(cur);
	}
	if (idx != 6)
		return NL_SKIP;
	int target_idx = -1;
	if (ctx->ntargets > 0) {
		for (int i = 0; i < ctx->ntargets; i++) {
			if (memcmp(ta, ctx->targets[i], 6) == 0) {
				target_idx = i;
				break;
			}
		}
		if (target_idx < 0 ||
		    ctx->target_counts[target_idx] >= MT76_CSI_MAX_TARGET_RECS)
			return NL_SKIP;
	} else {
		/* Idle sweep: keep records fair across transmitters so one
		 * chatty peer cannot fill the bounded capture buffer. */
		int same_ta = 0;
		for (int i = 0; i < ctx->n; i++)
			if (memcmp(ctx->recs[i].ta, ta, 6) == 0)
				same_ta++;
		if (same_ta >= MT76_CSI_MAX_TARGET_RECS)
			return NL_SKIP;
	}
	struct mt76_csi_rec *rec = &ctx->recs[ctx->n];
	memset(rec, 0, sizeof(*rec));
	rec->data_num = (uint16_t)data_num;
	rec->ts = ts;
	rec->tx_idx = tx_idx;
	rec->rx_idx = rx_idx;
	rec->chain_info = chain_info;
	memcpy(rec->ta, ta, 6);
	idx = 0;
	nla_for_each_nested(cur, i_attr, rem) {
		if (idx < rec->data_num && nla_len(cur) >= 2)
			rec->i[idx++] = (int16_t)nla_get_u16(cur);
	}
	if (idx != rec->data_num)
		return NL_SKIP;
	idx = 0;
	nla_for_each_nested(cur, q_attr, rem) {
		if (idx < rec->data_num && nla_len(cur) >= 2)
			rec->q[idx++] = (int16_t)nla_get_u16(cur);
	}
	if (idx != rec->data_num)
		return NL_SKIP;
	if (target_idx >= 0)
		ctx->target_counts[target_idx]++;
	ctx->n++;
	return NL_SKIP;
}

static uint32_t freq_mhz_for_channel(unsigned op_class, unsigned channel)
{
	uint32_t freq = 0;
	if (op_class >= 81 && op_class <= 84 && channel >= 1 && channel <= 14)
		freq = channel == 14 ? 2484u : 2407u + 5u * channel;
	else if (op_class >= 115 && op_class <= 130 && channel >= 1 && channel <= 196)
		freq = 5000u + 5u * channel;
	else if (op_class >= 131 && op_class <= 137 && channel >= 1 && channel <= 233)
		freq = 5950u + 5u * channel;
	return (freq >= 2400u && freq <= 7125u) ? freq : 0u;
}

static struct mt76_csi_layout mt76_detect_layout(void)
{
	/* mt7996e is connac3; mt7915e/mt7986e (mt7915 module) is connac2. */
	if (access("/sys/module/mt7996e", F_OK) == 0)
		return (struct mt76_csi_layout) {
			.connac3 = true, .attr_dump_num = 7, .attr_data = 8,
			.val2_u8 = false,
		};
	return (struct mt76_csi_layout) {
		.connac3 = false, .attr_dump_num = 9, .attr_data = 10,
		.val2_u8 = true,
	};
}

static void mt76_collect_pairs(const struct mt76_dump_ctx *ctx,
			       const uint8_t target[6], uint32_t freq,
			       struct bearing_capture_result *out)
{
	uint32_t seen[BEARING_CAPTURE_MAX_OBS] = {0};
	int seen_n = 0;
	for (int i = 0; i < ctx->n && out->count < BEARING_CAPTURE_MAX_OBS; i++) {
		const struct mt76_csi_rec *a = &ctx->recs[i];
		if (memcmp(a->ta, target, 6) != 0)
			continue;
		const struct mt76_csi_rec *b = NULL;
		for (int j = 0; j < ctx->n; j++) {
			if (j == i || ctx->recs[j].rx_idx == a->rx_idx)
				continue;
			if (memcmp(ctx->recs[j].ta, target, 6) != 0)
				continue;
			if (ctx->recs[j].ts != a->ts)
				continue;
			if (!b || ctx->recs[j].rx_idx < b->rx_idx)
				b = &ctx->recs[j];
		}
		if (!b)
			continue;
		if (a->ts) {
			bool dup = false;
			for (int k = 0; k < seen_n; k++)
				if (seen[k] == a->ts) { dup = true; break; }
			if (dup)
				continue;
			if (seen_n < BEARING_CAPTURE_MAX_OBS)
				seen[seen_n++] = a->ts;
		}
		const struct mt76_csi_rec *c0 = a->rx_idx < b->rx_idx ? a : b;
		const struct mt76_csi_rec *c1 = a->rx_idx < b->rx_idx ? b : a;
		size_t n = c0->data_num < c1->data_num ? c0->data_num : c1->data_num;
		int32_t ph = 0;
		uint32_t sg = 0;
		if (!bearing_phase_from_iq(c0->i, c0->q, c1->i, c1->q,
					   n, &ph, &sg))
			continue;
		if (!bearing_obs_valid(ph, sg, freq))
			continue;
		struct bearing_capture_obs *o = &out->obs[out->count++];
		o->phase_mdeg = ph;
		o->sigma_mdeg = sg;
		o->freq_mhz = freq;
		snprintf(o->method, sizeof(o->method), "csi");
	}
}

static int capture_mt76_csi_multi(const char *iface, const char *bssid,
				  uint8_t (*targets)[6], int ntargets,
				  unsigned op_class, unsigned channel,
				  uint32_t timeout_ms, unsigned frame_type,
				  struct bearing_capture_result *results,
				  int max_results, bool idle_sweep)
{
	uint32_t freq = freq_mhz_for_channel(op_class, channel);
	if (!freq)
		return 0;
	int ifindex = if_nametoindex(iface);
	if (!ifindex)
		return 0;
	struct mt76_csi_layout layout = mt76_detect_layout();
	struct unl unl;
	if (unl_genl_init(&unl, "nl80211") < 0)
		return 0;
	bool sta_added[BEARING_CAPTURE_MAX_TARGETS] = {false};
	bool active_added = false, started = false;
	int ret = 0;
	if (!layout.connac3) {
		/* Connac2: configure the frame-type filter and event output,
		 * then start. Firmware only emits CSI_REPORT events for real
		 * over-the-air QoS Data frames; target filtering is done from
		 * the dumped records so no firmware MAC filter is required. */
		ret = mt76_set_csi(&unl, ifindex, &layout, 2,
				   MT76_CSI_CFG_FRAME_TYPE, 0, frame_type,
				   NULL, 0);
		if (ret == 0)
			ret = mt76_set_csi(&unl, ifindex, &layout, 2,
					   MT76_CSI_CFG_OUTPUT_EVENT, 1, 0,
					   NULL, 0);
		if (ret == 0)
			ret = mt76_set_csi(&unl, ifindex, &layout, 1, 0, 0, 0,
					   NULL, 0);
		if (ret == 0)
			started = true;
	} else {
		for (int i = 0; i < ntargets; i++) {
			ret = mt76_set_csi(&unl, ifindex, &layout, 2,
					   MT76_CSI_CFG_STA_FILTER, 1, 1,
					   targets[i], 0);
			if (ret)
				break;
			sta_added[i] = true;
		}
		bool filters_ok = ntargets == 0 ||
			(ret == 0 && sta_added[ntargets - 1]);
		if (filters_ok) {
			const uint8_t *first = ntargets > 0 ? targets[0] : NULL;
			ret = mt76_set_csi(&unl, ifindex, &layout, 2, 9, 0, 1,
					   first, 0);
			if (ret == 0) {
				active_added = true;
				ret = mt76_set_csi(&unl, ifindex, &layout, 2, 9,
						   (12u << 2) | 2u, 1000, NULL, 0);
			}
			if (ret == 0 && active_added)
				ret = mt76_set_csi(&unl, ifindex, &layout, 1, 0, 0, 0,
						   NULL, 0);
			if (ret == 0)
				started = true;
		}
	}
	int result_count = 0;
	if (started) {
		struct mt76_dump_ctx *ctx = calloc(1, sizeof(*ctx));
		if (ctx) {
			ctx->unl = &unl;
			ctx->layout = &layout;
			ctx->targets = ntargets > 0 ? targets : NULL;
			ctx->ntargets = ntargets;
			uint64_t deadline = monotonic_ms() + timeout_ms;
			while (monotonic_ms() < deadline && ctx->n < MT76_CSI_MAX_RECS) {
				struct nl_msg *msg = unl_genl_msg(&unl, NL80211_CMD_VENDOR, true);
				if (!msg)
					break;
				if (nla_put_u32(msg, NL80211_ATTR_IFINDEX, (uint32_t)ifindex) ||
				    nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, MTK_NL80211_VENDOR_ID) ||
				    nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD,
						MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL)) {
					nlmsg_free(msg);
					break;
				}
				struct nlattr *data = nla_nest_start(msg,
								     NL80211_ATTR_VENDOR_DATA | NLA_F_NESTED);
				if (!data) {
					nlmsg_free(msg);
					break;
				}
				if (nla_put_u16(msg, layout.attr_dump_num, 3)) {
					nlmsg_free(msg);
					break;
				}
				nla_nest_end(msg, data);
				int before = ctx->n;
				ret = mt76_request(&unl, msg, mt76_dump_cb, ctx,
						   BEARING_MT76_REQ_TIMEOUT_MS);
				if (ret == 0 && ctx->n > before)
					continue;
				usleep(50000);
			}
			if (ntargets > 0) {
				for (int i = 0; i < ntargets &&
				     result_count < max_results; i++) {
					struct bearing_capture_result *out =
						&results[result_count];
					memset(out, 0, sizeof(*out));
					snprintf(out->mac, sizeof(out->mac),
						 "%02x:%02x:%02x:%02x:%02x:%02x",
						 targets[i][0], targets[i][1],
						 targets[i][2], targets[i][3],
						 targets[i][4], targets[i][5]);
					snprintf(out->iface, sizeof(out->iface), "%s", iface);
					snprintf(out->bssid, sizeof(out->bssid), "%s", bssid);
					mt76_collect_pairs(ctx, targets[i], freq, out);
					if (out->count)
						result_count++;
				}
			} else if (idle_sweep) {
				uint64_t now = monotonic_ms();
				for (int i = 0; i < ctx->n &&
				     result_count < max_results; i++) {
					const struct mt76_csi_rec *rec = &ctx->recs[i];
					bool seen = false;
					for (int j = 0; j < i; j++) {
						if (memcmp(ctx->recs[j].ta, rec->ta, 6) == 0) {
							seen = true;
							break;
						}
					}
					if (seen || bg_seen_recent(rec->ta, now))
						continue;
					struct bearing_capture_result *out =
						&results[result_count];
					memset(out, 0, sizeof(*out));
					snprintf(out->mac, sizeof(out->mac),
						 "%02x:%02x:%02x:%02x:%02x:%02x",
						 rec->ta[0], rec->ta[1], rec->ta[2],
						 rec->ta[3], rec->ta[4], rec->ta[5]);
					snprintf(out->iface, sizeof(out->iface), "%s", iface);
					snprintf(out->bssid, sizeof(out->bssid), "%s", bssid);
					mt76_collect_pairs(ctx, rec->ta, freq, out);
					if (out->count) {
						bg_seen_mark(rec->ta, now);
						result_count++;
					}
				}
			}
			free(ctx);
		}
	}
	/* Remove any connac3 station filters before stopping: mode 0 clears
	 * the driver's filter list, so a later delete would return -ENOENT. */
	int err = 0;
	for (int i = 0; i < ntargets; i++) {
		if (!sta_added[i])
			continue;
		int r = mt76_set_csi(&unl, ifindex, &layout, 2,
				     MT76_CSI_CFG_STA_FILTER, 1, 0,
				     targets[i], 0);
		if (r && !err)
			err = r;
	}
	if (active_added) {
		const uint8_t *first = ntargets > 0 ? targets[0] : NULL;
		int r = mt76_set_csi(&unl, ifindex, &layout, 2, 9, 0, 0,
				     first, 0);
		if (r && !err)
			err = r;
	}
	if (started) {
		int r = mt76_set_csi(&unl, ifindex, &layout, 0, 0, 0, 0,
				     NULL, 0);
		if (r && !err)
			err = r;
	}
	if (err)
		fprintf(stderr, "bearing: mt76 CSI cleanup failed: %d\n", err);
	unl_free(&unl);
	return result_count;
}

static void *bearing_worker_main(void *arg)
{
	(void)arg;
	for (;;) {
		struct bearing_req req;
		pthread_mutex_lock(&g_q_lock);
		while (g_q_count == 0)
			pthread_cond_wait(&g_q_cond, &g_q_lock);
		req = g_q[g_q_head];
		g_q_head = (g_q_head + 1) % BEARING_QUEUE_MAX;
		g_q_count--;
		g_busy = true;
		pthread_mutex_unlock(&g_q_lock);

		if (req.background || req.n_macs > 0) {
			uint8_t targets[BEARING_CAPTURE_MAX_TARGETS][6];
			int ntargets = 0;
			for (int i = 0; i < req.n_macs; i++) {
				char canon[18];
				if (canonical_mac(req.macs[i], canon,
						  targets[ntargets]))
					ntargets++;
			}
			bool cfr_done = false;
			if (!req.background && ntargets > 0 &&
			    access("/sys/module/ath12k", F_OK) == 0) {
				uint64_t deadline = monotonic_ms() +
						    BEARING_CFR_MULTI_BUDGET_MS;
				for (int i = 0; i < ntargets; i++) {
					uint64_t now = monotonic_ms();
					if (now >= deadline)
						break;
					uint64_t remaining = deadline - now;
					uint64_t per_target = remaining <
						BEARING_CFR_MULTI_TIMEOUT_MS ?
						remaining : BEARING_CFR_MULTI_TIMEOUT_MS;
					struct bearing_capture_result r;
					memset(&r, 0, sizeof(r));
					snprintf(r.mac, sizeof(r.mac), "%s",
						 req.macs[i]);
					snprintf(r.iface, sizeof(r.iface), "%s",
						 req.iface);
					snprintf(r.bssid, sizeof(r.bssid), "%s",
						 req.bssid);
					if (capture_ath12k_cfr(
						    req.iface, req.macs[i],
						    per_target, &r) > 0) {
						cfr_done = true;
						write_result(&r);
					}
				}
			}
			if (!cfr_done) {
				struct bearing_capture_result results[BEARING_CAPTURE_MAX_TARGETS];
				memset(results, 0, sizeof(results));
				int n = capture_mt76_csi_multi(
					req.iface, req.bssid,
					ntargets > 0 ? targets : NULL, ntargets,
					req.op_class, req.channel,
					req.background ? BEARING_BG_TIMEOUT_MS :
							 BEARING_MT76_TIMEOUT_MS,
					req.background ? BEARING_FRAME_TYPE_QOS_DATA :
							 req.frame_type,
					results, BEARING_CAPTURE_MAX_TARGETS,
					req.background && ntargets == 0);
				for (int i = 0; i < n; i++)
					write_result(&results[i]);
			}
		} else {
			struct bearing_capture_result r;
			memset(&r, 0, sizeof(r));
			snprintf(r.mac, sizeof(r.mac), "%s", req.mac);
			snprintf(r.iface, sizeof(r.iface), "%s", req.iface);
			snprintf(r.bssid, sizeof(r.bssid), "%s", req.bssid);
			if (capture_ath12k_cfr(req.iface, req.mac,
					       BEARING_CFR_TIMEOUT_MS, &r) == 0) {
				uint8_t target[6];
				char canon[18];
				if (canonical_mac(req.mac, canon, target)) {
					struct bearing_capture_result tmp;
					memset(&tmp, 0, sizeof(tmp));
					int n = capture_mt76_csi_multi(
						req.iface, req.bssid, &target, 1,
						req.op_class, req.channel,
						BEARING_MT76_TIMEOUT_MS,
						BEARING_FRAME_TYPE_QOS_DATA,
						&tmp, 1, false);
					if (n > 0) {
						r.count = tmp.count;
						memcpy(r.obs, tmp.obs, sizeof(r.obs));
					}
				}
			}
			if (r.count > 0)
				write_result(&r);
		}
		pthread_mutex_lock(&g_q_lock);
		g_busy = false;
		pthread_mutex_unlock(&g_q_lock);
	}
	return NULL;
}

void bearing_capture_init(bearing_capture_report_cb cb)
{
	g_report_cb = cb;
	if (g_worker_started)
		return;
	if (pipe2(g_pipe, O_CLOEXEC | O_NONBLOCK) != 0)
		return;
	g_pipe_fd.fd = g_pipe[0];
	g_pipe_fd.cb = pipe_cb;
	uloop_fd_add(&g_pipe_fd, ULOOP_READ);
	pthread_t tid;
	if (pthread_create(&tid, NULL, bearing_worker_main, NULL) == 0) {
		pthread_detach(tid);
		g_worker_started = true;
	} else {
		uloop_fd_delete(&g_pipe_fd);
		close(g_pipe[0]);
		close(g_pipe[1]);
		g_pipe[0] = g_pipe[1] = -1;
	}
}

bool bearing_capture_busy(void)
{
	pthread_mutex_lock(&g_q_lock);
	bool busy = g_busy || g_q_count > 0;
	pthread_mutex_unlock(&g_q_lock);
	return busy;
}

bool bearing_capture_background_request(const char *iface, const char *bssid,
					unsigned op_class, unsigned channel,
					const char *const *macs, int n_macs)
{
	if (!g_worker_started || !iface || !bssid)
		return false;
	if (!valid_iface(iface) || !op_class || !channel)
		return false;
	if (n_macs < 0 || n_macs > BEARING_CAPTURE_MAX_TARGETS)
		return false;
	if (n_macs > 0 && !macs)
		return false;
	if (access("/sys/module/mt7915e", F_OK) != 0 &&
	    access("/sys/module/mt7996e", F_OK) != 0)
		return false;
	char cbssid[18], canon[18];
	uint8_t bytes[6];
	if (!canonical_mac(bssid, cbssid, bytes))
		return false;
	char cmacs[BEARING_CAPTURE_MAX_TARGETS][18];
	for (int i = 0; i < n_macs; i++) {
		if (!canonical_mac(macs[i], canon, bytes))
			return false;
		memcpy(cmacs[i], canon, sizeof(cmacs[i]));
	}
	bool queued = false;
	pthread_mutex_lock(&g_q_lock);
	if (g_q_count < BEARING_QUEUE_MAX) {
		struct bearing_req *r = &g_q[g_q_tail];
		memset(r, 0, sizeof(*r));
		snprintf(r->iface, sizeof(r->iface), "%s", iface);
		snprintf(r->bssid, sizeof(r->bssid), "%s", cbssid);
		r->op_class = op_class;
		r->channel = channel;
		r->background = true;
		r->n_macs = (uint8_t)n_macs;
		for (int i = 0; i < n_macs; i++)
			memcpy(r->macs[i], cmacs[i], sizeof(r->macs[i]));
		g_q_tail = (g_q_tail + 1) % BEARING_QUEUE_MAX;
		g_q_count++;
		pthread_cond_signal(&g_q_cond);
		queued = true;
	}
	pthread_mutex_unlock(&g_q_lock);
	return queued;
}

bool bearing_capture_multi_request(const char *iface, const char *bssid,
				   unsigned op_class, unsigned channel,
				   const char *const *macs, int n_macs,
				   unsigned frame_type)
{
	if (!g_worker_started || !iface || !bssid || !macs ||
	    n_macs < 1 || n_macs > BEARING_CAPTURE_MAX_TARGETS)
		return false;
	if (!valid_iface(iface) || !op_class || !channel)
		return false;
	if (frame_type != BEARING_FRAME_TYPE_BEACON &&
	    frame_type != BEARING_FRAME_TYPE_QOS_DATA)
		return false;
	char cbssid[18], canon[18];
	uint8_t bytes[6];
	if (!canonical_mac(bssid, cbssid, bytes))
		return false;
	char cmacs[BEARING_CAPTURE_MAX_TARGETS][18];
	for (int i = 0; i < n_macs; i++) {
		if (!canonical_mac(macs[i], canon, bytes))
			return false;
		memcpy(cmacs[i], canon, sizeof(cmacs[i]));
	}
	bool queued = false;
	pthread_mutex_lock(&g_q_lock);
	if (g_q_count < BEARING_QUEUE_MAX) {
		struct bearing_req *r = &g_q[g_q_tail];
		memset(r, 0, sizeof(*r));
		snprintf(r->iface, sizeof(r->iface), "%s", iface);
		snprintf(r->bssid, sizeof(r->bssid), "%s", cbssid);
		r->op_class = op_class;
		r->channel = channel;
		r->frame_type = frame_type;
		r->n_macs = (uint8_t)n_macs;
		for (int i = 0; i < n_macs; i++)
			memcpy(r->macs[i], cmacs[i], sizeof(r->macs[i]));
		g_q_tail = (g_q_tail + 1) % BEARING_QUEUE_MAX;
		g_q_count++;
		pthread_cond_signal(&g_q_cond);
		queued = true;
	}
	pthread_mutex_unlock(&g_q_lock);
	return queued;
}

bool bearing_capture_request(const char *mac, const char *iface,
			     const char *bssid, unsigned op_class,
			     unsigned channel)
{
	if (!g_worker_started || !mac || !iface || !bssid)
		return false;
	if (!valid_iface(iface) || !op_class || !channel)
		return false;
	char cmac[18], cbssid[18];
	uint8_t bytes[6];
	if (!canonical_mac(mac, cmac, bytes) ||
	    !canonical_mac(bssid, cbssid, bytes))
		return false;
	bool queued = false;
	pthread_mutex_lock(&g_q_lock);
	if (g_q_count < BEARING_QUEUE_MAX) {
		struct bearing_req *r = &g_q[g_q_tail];
		memset(r, 0, sizeof(*r));
		snprintf(r->mac, sizeof(r->mac), "%s", cmac);
		snprintf(r->iface, sizeof(r->iface), "%s", iface);
		snprintf(r->bssid, sizeof(r->bssid), "%s", cbssid);
		r->op_class = op_class;
		r->channel = channel;
		g_q_tail = (g_q_tail + 1) % BEARING_QUEUE_MAX;
		g_q_count++;
		pthread_cond_signal(&g_q_cond);
		queued = true;
	}
	pthread_mutex_unlock(&g_q_lock);
	return queued;
}

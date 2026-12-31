/*
 * Active AP-to-AP CSI sounding.
 *
 * Protocol references: IEEE 802.11-2020 §9.2.4.1.3 (frame control type and
 * subtype; QoS Data subtype), §9.2.4.5 (QoS Control), §9.3.2.1 (To DS/From
 * DS and address fields), and docs/spec/csi-cfr-bearing.md (active sounding
 * frames for mt76 CSI).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <libubox/uloop.h>

#include "sounding.h"

#define SOUNDING_DIR "/var/run/wavetail-sounding"

struct sounding_entry {
	bool active;
	struct sounding_cfg cfg;
	uint64_t cfg_hash;
	char sta_ifname[16];
	int ifindex;
	int tx_fd;
	struct sockaddr_ll sll;
	uint8_t src[6];
	uint8_t dst[6];
	uint32_t seq;
};

static struct sounding_entry g_entries[SOUNDING_MAX];
static struct uloop_timeout g_tx_timer;
static bool g_shutting_down;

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

static bool parse_mac(const char *s, uint8_t out[6])
{
	if (!s || strlen(s) != 17)
		return false;
	for (int i = 0; i < 6; i++) {
		if (i > 0 && s[i * 3 - 1] != ':')
			return false;
		int hi = hex_nibble(s[i * 3]);
		int lo = hex_nibble(s[i * 3 + 1]);
		if (hi < 0 || lo < 0)
			return false;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return true;
}

static bool valid_ifname(const char *s)
{
	if (!s || !*s || strlen(s) > 15)
		return false;
	if (strncmp(s, "wtsnd", 5) == 0)
		return false;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (!((*p >= 'a' && *p <= 'z') ||
		      (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') ||
		      *p == '_' || *p == '-'))
			return false;
	}
	return true;
}

static bool valid_wpa_text(const char *s, size_t max_len, size_t min_len)
{
	if (!s)
		return false;
	size_t n = strlen(s);
	if (n < min_len || n > max_len)
		return false;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (*p < 0x20 || *p == 0x7f || *p == '"' || *p == '\\')
			return false;
	}
	return true;
}

static bool valid_psk(const char *s)
{
	if (!s)
		return false;
	size_t n = strlen(s);
	if (n == 64) {
		for (const char *p = s; *p; p++)
			if (hex_nibble(*p) < 0)
				return false;
		return true;
	}
	return valid_wpa_text(s, 63, 8);
}

bool sounding_is_sta_mac(const char *mac)
{
	uint8_t m[6];
	return mac && parse_mac(mac, m) && m[0] == 0x02 &&
	       m[1] == 0x57 && m[2] == 0x54;
}

static bool valid_unicast_mac(const char *s)
{
	uint8_t mac[6];
	if (!parse_mac(s, mac))
		return false;
	if ((mac[0] & 1) != 0)
		return false;
	bool all_zero = true;
	for (int i = 0; i < 6; i++)
		if (mac[i])
			all_zero = false;
	return !all_zero;
}

static bool valid_sounding_mac(const char *s)
{
	uint8_t mac[6];
	return valid_unicast_mac(s) && parse_mac(s, mac) &&
	       mac[0] == 0x02 && mac[1] == 0x57 && mac[2] == 0x54;
}

bool sounding_valid_cfg(const struct sounding_cfg *cfg)
{
	if (!cfg)
		return false;
	if (!valid_ifname(cfg->local_ifname))
		return false;
	if (!valid_unicast_mac(cfg->local_bssid) ||
	    !valid_unicast_mac(cfg->peer_bssid) ||
	    !valid_sounding_mac(cfg->sta_mac) ||
	    !valid_sounding_mac(cfg->target_sta_mac))
		return false;
	if (strcmp(cfg->sta_mac, cfg->target_sta_mac) == 0 ||
	    strcmp(cfg->sta_mac, cfg->local_bssid) == 0 ||
	    strcmp(cfg->target_sta_mac, cfg->local_bssid) == 0)
		return false;
	if (!valid_wpa_text(cfg->ssid, 32, 1))
		return false;
	if (!valid_psk(cfg->key))
		return false;
	if (cfg->frequency_mhz < 2400 || cfg->frequency_mhz > 7125)
		return false;
	if (strcmp(cfg->band, "2g") != 0 && strcmp(cfg->band, "5g") != 0 &&
	    strcmp(cfg->band, "6g") != 0)
		return false;
	return true;
}

bool sounding_build_wpa_config(char *out, size_t outlen,
			       const struct sounding_cfg *cfg)
{
	if (!out || !outlen || !sounding_valid_cfg(cfg))
		return false;
	int n = snprintf(out, outlen,
			 "network={\n"
			 "\tssid=\"%s\"\n"
			 "\tbssid=%s\n"
			 "\tkey_mgmt=WPA-PSK\n"
			 "\tpsk=\"%s\"\n"
			 "\tscan_freq=%u\n"
			 "\tfreq_list=%u\n"
			 "}\n",
			 cfg->ssid, cfg->peer_bssid, cfg->key,
			 cfg->frequency_mhz, cfg->frequency_mhz);
	return n > 0 && (size_t)n < outlen;
}

void sounding_build_probe_frame(uint8_t out[SOUNDING_PROBE_LEN],
				const uint8_t src[6], const uint8_t dst[6],
				uint32_t seq)
{
	memset(out, 0, SOUNDING_PROBE_LEN);
	memcpy(out, dst, 6);
	memcpy(out + 6, src, 6);
	out[12] = (uint8_t)(SOUNDING_PROBE_ETHERTYPE >> 8);
	out[13] = (uint8_t)(SOUNDING_PROBE_ETHERTYPE & 0xff);
	out[14] = 'W';
	out[15] = 'T';
	out[16] = 'S';
	out[17] = 'S';
	out[18] = (uint8_t)(seq & 0xff);
	out[19] = (uint8_t)((seq >> 8) & 0xff);
	out[20] = (uint8_t)((seq >> 16) & 0xff);
	out[21] = (uint8_t)((seq >> 24) & 0xff);
}

static uint64_t fnv1a_bytes(uint64_t h, const void *data, size_t len)
{
	const uint8_t *p = data;
	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static uint64_t cfg_hash(const struct sounding_cfg *cfg)
{
	uint64_t h = 1469598103934665603ULL;
	h = fnv1a_bytes(h, cfg->local_ifname, sizeof(cfg->local_ifname));
	h = fnv1a_bytes(h, cfg->local_bssid, sizeof(cfg->local_bssid));
	h = fnv1a_bytes(h, cfg->peer_bssid, sizeof(cfg->peer_bssid));
	h = fnv1a_bytes(h, cfg->ssid, sizeof(cfg->ssid));
	h = fnv1a_bytes(h, cfg->key, sizeof(cfg->key));
	h = fnv1a_bytes(h, &cfg->frequency_mhz, sizeof(cfg->frequency_mhz));
	h = fnv1a_bytes(h, cfg->sta_mac, sizeof(cfg->sta_mac));
	h = fnv1a_bytes(h, cfg->target_sta_mac, sizeof(cfg->target_sta_mac));
	h = fnv1a_bytes(h, cfg->band, sizeof(cfg->band));
	return h;
}

static uint64_t mono_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL +
	       (uint64_t)ts.tv_nsec / 1000000ULL;
}

static bool ensure_sounding_dir(void)
{
	struct stat st;
	if (lstat("/var/run", &st) != 0 || !S_ISDIR(st.st_mode) ||
	    st.st_uid != 0 || (st.st_mode & 0022) != 0)
		return false;
	if (lstat(SOUNDING_DIR, &st) != 0) {
		if (errno != ENOENT || mkdir(SOUNDING_DIR, 0700) != 0)
			return false;
		if (lstat(SOUNDING_DIR, &st) != 0)
			return false;
	}
	return S_ISDIR(st.st_mode) && st.st_uid == 0 &&
	       (st.st_mode & 0777) == 0700;
}

static void config_paths(unsigned idx, char *conf, size_t conflen,
			 char *pid, size_t pidlen)
{
	snprintf(conf, conflen, SOUNDING_DIR "/snd-%u.conf", idx);
	snprintf(pid, pidlen, SOUNDING_DIR "/snd-%u.pid", idx);
}

struct sounding_async_cmd {
	struct uloop_process proc;
	bool done;
	int status;
};

static void async_cmd_cb(struct uloop_process *p, int ret)
{
	struct sounding_async_cmd *c =
		(struct sounding_async_cmd *)((char *)p -
					     offsetof(struct sounding_async_cmd, proc));
	c->done = true;
	c->status = WIFEXITED(ret) ? WEXITSTATUS(ret) : -1;
}

static void waitpid_blocking(pid_t pid)
{
	int status;
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
}

static int run_argv(char *const argv[], int timeout_ms)
{
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
#ifdef SYS_close_range
		if (syscall(SYS_close_range, 3, ~0U, 0) != 0)
#endif
			for (int fd = 3; fd < 4096; fd++)
				close(fd);
		int nullfd = open("/dev/null", O_RDWR);
		if (nullfd >= 0) {
			dup2(nullfd, STDIN_FILENO);
			dup2(nullfd, STDOUT_FILENO);
			dup2(nullfd, STDERR_FILENO);
			if (nullfd > STDERR_FILENO)
				close(nullfd);
		}
		execv(argv[0], argv);
		_exit(127);
	}
	struct sounding_async_cmd c = {
		.proc = { .cb = async_cmd_cb, .pid = pid },
		.done = false,
		.status = -1,
	};
	if (uloop_process_add(&c.proc) < 0) {
		kill(pid, SIGKILL);
		waitpid_blocking(pid);
		return -1;
	}
	uint64_t deadline = mono_ms() +
		(uint64_t)(timeout_ms > 0 ? timeout_ms : 2000);
	while (!c.done) {
		uint64_t now = mono_ms();
		if (now >= deadline)
			break;
		uint64_t remain = deadline - now;
		uloop_run_timeout(remain > 50 ? 50 : (int)remain);
	}
	if (!c.done) {
		uloop_process_delete(&c.proc);
		kill(pid, SIGKILL);
		waitpid_blocking(pid);
		return -1;
	}
	return c.status;
}

static bool read_proc_exe_basename(pid_t pid, char *out, size_t outlen)
{
	char path[64], link[256];
	snprintf(path, sizeof(path), "/proc/%ld/exe", (long)pid);
	ssize_t n = readlink(path, link, sizeof(link) - 1);
	if (n <= 0)
		return false;
	link[n] = 0;
	const char *base = strrchr(link, '/');
	base = base ? base + 1 : link;
	const char *deleted = strstr(base, " (deleted)");
	size_t blen = deleted ? (size_t)(deleted - base) : strlen(base);
	if (!blen || blen + 1 > outlen)
		return false;
	memcpy(out, base, blen);
	out[blen] = 0;
	return true;
}

static bool proc_is_wpa(pid_t pid, const char *sta_ifname,
			const char *conf_path)
{
	if (pid <= 1)
		return false;
	char proc_path[64], exe[64], buf[1024];
	snprintf(proc_path, sizeof(proc_path), "/proc/%ld", (long)pid);
	struct stat st;
	if (stat(proc_path, &st) != 0 || st.st_uid != 0)
		return false;
	if (!read_proc_exe_basename(pid, exe, sizeof(exe)))
		return false;
	if (strcmp(exe, "wpa_supplicant") != 0 && strcmp(exe, "wpad") != 0)
		return false;
	snprintf(proc_path, sizeof(proc_path), "/proc/%ld/cmdline", (long)pid);
	int fd = open(proc_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = 0;
	bool have_iface = false, have_conf = false;
	const char *prev = NULL;
	ssize_t off = 0;
	while (off < n) {
		const char *arg = buf + off;
		size_t len = strlen(arg);
		if (prev && strcmp(prev, "-i") == 0 &&
		    strcmp(arg, sta_ifname) == 0)
			have_iface = true;
		if (prev && strcmp(prev, "-c") == 0 &&
		    strcmp(arg, conf_path) == 0)
			have_conf = true;
		prev = arg;
		off += (ssize_t)len + 1;
	}
	return have_iface && have_conf;
}

static pid_t read_pid_file(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -1;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0) {
		close(fd);
		return -1;
	}
	char buf[32];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	char *end = NULL;
	long v = strtol(buf, &end, 10);
	if (end == buf || v <= 1 || v > 4194304)
		return -1;
	while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r')
		end++;
	if (*end)
		return -1;
	return (pid_t)v;
}

static int open_pidfd(pid_t pid)
{
#ifdef SYS_pidfd_open
	return (int)syscall(SYS_pidfd_open, pid, 0);
#else
	(void)pid;
	return -1;
#endif
}

static void signal_pidfd(int pidfd, pid_t pid, int sig)
{
#ifdef SYS_pidfd_send_signal
	if (pidfd >= 0 &&
	    syscall(SYS_pidfd_send_signal, pidfd, sig, NULL, 0) == 0)
		return;
#endif
	(void)pidfd;
	kill(pid, sig);
}

static void stop_wpa(const char *sta_ifname, const char *conf_path,
		     const char *pid_path)
{
	pid_t pid = read_pid_file(pid_path);
	if (pid > 1 && proc_is_wpa(pid, sta_ifname, conf_path)) {
		int pidfd = open_pidfd(pid);
		signal_pidfd(pidfd, pid, SIGTERM);
		uint64_t deadline = mono_ms() + 500;
		while (mono_ms() < deadline) {
			if (!proc_is_wpa(pid, sta_ifname, conf_path))
				break;
			usleep(20000);
		}
		if (proc_is_wpa(pid, sta_ifname, conf_path))
			signal_pidfd(pidfd, pid, SIGKILL);
		if (pidfd >= 0)
			close(pidfd);
	}
	unlink(pid_path);
}

static bool iface_exists(const char *ifname)
{
	char path[128];
	snprintf(path, sizeof(path), "/sys/class/net/%s", ifname);
	return access(path, F_OK) == 0;
}

static bool iface_is_sounding(const char *ifname)
{
	char path[128], buf[32];
	snprintf(path, sizeof(path), "/sys/class/net/%s/address", ifname);
	FILE *f = fopen(path, "r");
	if (!f)
		return false;
	bool ok = fgets(buf, sizeof(buf), f) != NULL;
	fclose(f);
	if (!ok)
		return false;
	char *nl = strchr(buf, '\n');
	if (nl)
		*nl = 0;
	uint8_t mac[6];
	return parse_mac(buf, mac) && mac[0] == 0x02 &&
	       mac[1] == 0x57 && mac[2] == 0x54;
}

static void stop_index(unsigned idx)
{
	char conf[96], pid[96], sta_ifname[16];
	config_paths(idx, conf, sizeof(conf), pid, sizeof(pid));
	snprintf(sta_ifname, sizeof(sta_ifname), "wtsnd%u", idx);
	stop_wpa(sta_ifname, conf, pid);
	if (iface_exists(sta_ifname) && iface_is_sounding(sta_ifname)) {
		char *argv[] = { "/usr/sbin/iw", "dev", sta_ifname, "del", NULL };
		(void)run_argv(argv, 1000);
	}
	unlink(conf);
	unlink(pid);
}

static void stop_entry(struct sounding_entry *e, unsigned idx)
{
	if (e->tx_fd >= 0) {
		close(e->tx_fd);
		e->tx_fd = -1;
	}
	stop_index(idx);
	memset(e, 0, sizeof(*e));
	e->tx_fd = -1;
}

static bool phy_for_iface(const char *ifname, char *phy, size_t phylen)
{
	char path[128], link[256];
	snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211", ifname);
	ssize_t n = readlink(path, link, sizeof(link) - 1);
	if (n <= 0)
		return false;
	link[n] = 0;
	const char *base = strrchr(link, '/');
	base = base ? base + 1 : link;
	if (strncmp(base, "phy", 3) != 0 || !base[3])
		return false;
	for (const char *p = base + 3; *p; p++) {
		if (*p < '0' || *p > '9')
			return false;
	}
	size_t blen = strlen(base);
	if (blen + 1 > phylen)
		return false;
	memcpy(phy, base, blen + 1);
	return true;
}

static bool write_wpa_config(const char *path, const struct sounding_cfg *cfg)
{
	char text[1024];
	if (!sounding_build_wpa_config(text, sizeof(text), cfg))
		return false;
	unlink(path);
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
		      0600);
	if (fd < 0)
		return false;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
	    st.st_nlink != 1) {
		close(fd);
		unlink(path);
		return false;
	}
	size_t len = strlen(text);
	size_t off = 0;
	bool ok = true;
	while (off < len) {
		ssize_t n = write(fd, text + off, len - off);
		if (n <= 0) {
			if (n < 0 && errno == EINTR)
				continue;
			ok = false;
			break;
		}
		off += (size_t)n;
	}
	if (fchmod(fd, 0600) != 0)
		ok = false;
	if (close(fd) != 0)
		ok = false;
	if (!ok)
		unlink(path);
	return ok;
}

static bool setup_entry(struct sounding_entry *e, unsigned idx,
			const struct sounding_cfg *cfg)
{
	char conf[96], pid[96], phy[16];
	config_paths(idx, conf, sizeof(conf), pid, sizeof(pid));
	if (g_shutting_down || !ensure_sounding_dir() ||
	    !sounding_valid_cfg(cfg))
		return false;
	stop_entry(e, idx);
	e->tx_fd = -1;
	e->cfg = *cfg;
	e->cfg_hash = cfg_hash(cfg);
	snprintf(e->sta_ifname, sizeof(e->sta_ifname), "wtsnd%u", idx);
	if (!phy_for_iface(cfg->local_ifname, phy, sizeof(phy)))
		goto fail;
	if (iface_exists(e->sta_ifname)) {
		if (!iface_is_sounding(e->sta_ifname))
			goto fail;
		char *del_argv[] = {
			"/usr/sbin/iw", "dev", e->sta_ifname, "del", NULL
		};
		(void)run_argv(del_argv, 1000);
	}
	char *add_argv[] = {
		"/usr/sbin/iw", "phy", phy, "interface", "add", e->sta_ifname,
		"type", "managed", "addr", e->cfg.sta_mac, NULL
	};
	if (run_argv(add_argv, 2000) != 0 || g_shutting_down)
		goto fail;
	char *up_argv[] = { "/sbin/ip", "link", "set", e->sta_ifname, "up", NULL };
	if (run_argv(up_argv, 1000) != 0 || g_shutting_down)
		goto fail;
	char *ps_argv[] = {
		"/usr/sbin/iw", "dev", e->sta_ifname, "set",
		"power_save", "off", NULL
	};
	(void)run_argv(ps_argv, 1000);
	if (!write_wpa_config(conf, &e->cfg) || g_shutting_down)
		goto fail;
	char *wpa_argv[] = {
		"/usr/sbin/wpa_supplicant", "-Dnl80211", "-i", e->sta_ifname,
		"-c", conf, "-B", "-P", pid, "-s", NULL
	};
	if (run_argv(wpa_argv, 3000) != 0 || g_shutting_down)
		goto fail;
	int ifindex = (int)if_nametoindex(cfg->local_ifname);
	if (!ifindex)
		goto fail;
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
			htons(SOUNDING_PROBE_ETHERTYPE));
	if (fd < 0)
		goto fail;
	struct sockaddr_ll bind_sll;
	memset(&bind_sll, 0, sizeof(bind_sll));
	bind_sll.sll_family = AF_PACKET;
	bind_sll.sll_ifindex = ifindex;
	bind_sll.sll_protocol = htons(SOUNDING_PROBE_ETHERTYPE);
	if (bind(fd, (struct sockaddr *)&bind_sll, sizeof(bind_sll)) < 0) {
		close(fd);
		goto fail;
	}
#ifdef PACKET_IGNORE_OUTGOING
	int ignore_out = 1;
	(void)setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING,
			 &ignore_out, sizeof(ignore_out));
#endif
	if (!parse_mac(cfg->local_bssid, e->src) ||
	    !parse_mac(cfg->target_sta_mac, e->dst)) {
		close(fd);
		goto fail;
	}
	memset(&e->sll, 0, sizeof(e->sll));
	e->sll.sll_family = AF_PACKET;
	e->sll.sll_ifindex = ifindex;
	e->sll.sll_protocol = htons(SOUNDING_PROBE_ETHERTYPE);
	e->sll.sll_halen = 6;
	memcpy(e->sll.sll_addr, e->dst, 6);
	e->ifindex = ifindex;
	e->tx_fd = fd;
	e->seq = 0;
	e->active = true;
	return true;
fail:
	stop_entry(e, idx);
	return false;
}

static bool entry_healthy(const struct sounding_entry *e, unsigned idx)
{
	char conf[96], pid[96];
	config_paths(idx, conf, sizeof(conf), pid, sizeof(pid));
	if (!iface_exists(e->sta_ifname) ||
	    !iface_is_sounding(e->sta_ifname))
		return false;
	if ((int)if_nametoindex(e->cfg.local_ifname) != e->ifindex)
		return false;
	pid_t p = read_pid_file(pid);
	return p > 1 && proc_is_wpa(p, e->sta_ifname, conf);
}

static void cleanup_stale(void)
{
	for (unsigned i = 0; i < SOUNDING_MAX; i++)
		stop_index(i);
}

static bool get_str_field(struct json_object *obj, const char *key,
			  char *dst, size_t dstlen)
{
	json_object *v = NULL;
	if (!json_object_object_get_ex(obj, key, &v) || !v ||
	    json_object_get_type(v) != json_type_string)
		return false;
	const char *s = json_object_get_string(v);
	if (!s)
		return false;
	size_t n = strlen(s);
	if (n + 1 > dstlen)
		return false;
	memcpy(dst, s, n + 1);
	return true;
}

static bool parse_cfg(struct json_object *obj, struct sounding_cfg *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	bool ok = true;
	ok &= get_str_field(obj, "ifname", cfg->local_ifname, sizeof(cfg->local_ifname));
	ok &= get_str_field(obj, "local_bssid", cfg->local_bssid, sizeof(cfg->local_bssid));
	ok &= get_str_field(obj, "peer_bssid", cfg->peer_bssid, sizeof(cfg->peer_bssid));
	ok &= get_str_field(obj, "ssid", cfg->ssid, sizeof(cfg->ssid));
	ok &= get_str_field(obj, "key", cfg->key, sizeof(cfg->key));
	ok &= get_str_field(obj, "sta_mac", cfg->sta_mac, sizeof(cfg->sta_mac));
	ok &= get_str_field(obj, "target_sta_mac", cfg->target_sta_mac, sizeof(cfg->target_sta_mac));
	ok &= get_str_field(obj, "band", cfg->band, sizeof(cfg->band));
	json_object *v = NULL;
	if (!json_object_object_get_ex(obj, "frequency_mhz", &v) || !v ||
	    json_object_get_type(v) != json_type_int)
		return false;
	int64_t freq = json_object_get_int64(v);
	if (freq < 0 || freq > 1000000)
		return false;
	cfg->frequency_mhz = (uint32_t)freq;
	return ok;
}

static void tx_tick(struct uloop_timeout *timer)
{
	bool any = false;
	for (unsigned i = 0; i < SOUNDING_MAX; i++) {
		struct sounding_entry *e = &g_entries[i];
		if (!e->active)
			continue;
		any = true;
		if (e->tx_fd < 0)
			continue;
		bool duplicate = false;
		for (unsigned j = 0; j < i; j++) {
			const struct sounding_entry *prev = &g_entries[j];
			if (prev->active && prev->tx_fd >= 0 &&
			    prev->ifindex == e->ifindex &&
			    memcmp(prev->dst, e->dst, 6) == 0) {
				duplicate = true;
				break;
			}
		}
		if (duplicate)
			continue;
		uint8_t frame[SOUNDING_PROBE_LEN];
		sounding_build_probe_frame(frame, e->src, e->dst, e->seq++);
		ssize_t n = sendto(e->tx_fd, frame, sizeof(frame), MSG_DONTWAIT,
				   (struct sockaddr *)&e->sll, sizeof(e->sll));
		if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
		    errno != ENOBUFS && errno != ENXIO && errno != ENETDOWN) {
			if ((e->seq & 0xff) == 0)
				fprintf(stderr, "sounding %s: send failed: %s\n",
					e->cfg.band, strerror(errno));
		}
	}
	if (any)
		uloop_timeout_set(timer, SOUNDING_TX_INTERVAL_MS);
}

void sounding_init(void)
{
	g_shutting_down = false;
	for (unsigned i = 0; i < SOUNDING_MAX; i++) {
		memset(&g_entries[i], 0, sizeof(g_entries[i]));
		g_entries[i].tx_fd = -1;
	}
	g_tx_timer.cb = tx_tick;
	if (ensure_sounding_dir())
		cleanup_stale();
}

void sounding_shutdown(void)
{
	g_shutting_down = true;
	uloop_timeout_cancel(&g_tx_timer);
	for (unsigned i = 0; i < SOUNDING_MAX; i++) {
		stop_entry(&g_entries[i], i);
		stop_index(i);
	}
}

void sounding_apply(struct json_object *root)
{
	if (g_shutting_down)
		return;
	json_object *arr = NULL;
	size_t count = 0;
	if (root && json_object_object_get_ex(root, "sounding", &arr) &&
	    arr && json_object_get_type(arr) == json_type_array)
		count = json_object_array_length(arr);
	if (count > SOUNDING_MAX)
		count = SOUNDING_MAX;
	bool any = false;
	for (unsigned i = 0; i < SOUNDING_MAX; i++) {
		struct sounding_entry *e = &g_entries[i];
		if (i >= count) {
			if (e->active || e->sta_ifname[0])
				stop_entry(e, i);
			continue;
		}
		json_object *obj = json_object_array_get_idx(arr, i);
		if (!obj || json_object_get_type(obj) != json_type_object) {
			if (e->active || e->sta_ifname[0])
				stop_entry(e, i);
			continue;
		}
		struct sounding_cfg cfg;
		if (!parse_cfg(obj, &cfg) || !sounding_valid_cfg(&cfg)) {
			if (e->active || e->sta_ifname[0])
				stop_entry(e, i);
			continue;
		}
		uint64_t h = cfg_hash(&cfg);
		if (e->active && e->cfg_hash == h) {
			if (!entry_healthy(e, i)) {
				if (!setup_entry(e, i, &cfg))
					continue;
			}
		} else if (!setup_entry(e, i, &cfg)) {
			continue;
		}
		if (e->active)
			any = true;
	}
	if (any)
		uloop_timeout_set(&g_tx_timer, SOUNDING_TX_INTERVAL_MS);
	else
		uloop_timeout_cancel(&g_tx_timer);
}

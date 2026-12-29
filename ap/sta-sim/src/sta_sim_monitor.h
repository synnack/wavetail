/* Linux monitor-vif framing, shared with the socket-filter tests. */
#ifndef WAVETAIL_STA_SIM_MONITOR_H
#define WAVETAIL_STA_SIM_MONITOR_H

#include <linux/filter.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static inline uint32_t mac_word(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	       (uint32_t)p[2] << 8 | p[3];
}

/* Attach before binding the initially protocol-zero socket. Classic BPF
 * packet loads are big endian; radiotap's 16-bit it_len is little endian.
 * The program accepts frames from any configured BSSID and addressed either
 * to a configured client prefix/range or to relevant group addresses. */
#define SIM_BPF_MAX_INSNS 256
#define SIM_BPF_MAX_LABELS 32
#define SIM_BPF_MAX_PATCHES 128

struct sim_bpf_patch {
	int insn;
	int jt_label;
	int jf_label;
};

struct sim_bpf_builder {
	struct sock_filter code[SIM_BPF_MAX_INSNS];
	int n;
	int label[SIM_BPF_MAX_LABELS];
	int nlabels;
	struct sim_bpf_patch patch[SIM_BPF_MAX_PATCHES];
	int npatch;
	bool overflow;
};

static inline void sim_bpf_stmt(struct sim_bpf_builder *b, uint16_t code, uint32_t k)
{
	if (b->n >= SIM_BPF_MAX_INSNS) {
		b->overflow = true;
		return;
	}
	b->code[b->n++] = (struct sock_filter)BPF_STMT(code, k);
}

static inline void sim_bpf_jmp(struct sim_bpf_builder *b, uint16_t code,
			       uint32_t k, int jt_label, int jf_label)
{
	if (b->n >= SIM_BPF_MAX_INSNS || b->npatch >= SIM_BPF_MAX_PATCHES) {
		b->overflow = true;
		return;
	}
	int idx = b->n++;
	b->code[idx] = (struct sock_filter)BPF_JUMP(code, k, 0, 0);
	b->patch[b->npatch].insn = idx;
	b->patch[b->npatch].jt_label = jt_label;
	b->patch[b->npatch].jf_label = jf_label;
	b->npatch++;
}

static inline int sim_bpf_label(struct sim_bpf_builder *b)
{
	if (b->nlabels >= SIM_BPF_MAX_LABELS) {
		b->overflow = true;
		return 0;
	}
	b->label[b->nlabels] = -1;
	return b->nlabels++;
}

static inline void sim_bpf_place(struct sim_bpf_builder *b, int label)
{
	if (label >= 0 && label < b->nlabels)
		b->label[label] = b->n;
}

static inline int sim_bpf_finish(struct sim_bpf_builder *b)
{
	if (b->overflow)
		return -1;
	for (int i = 0; i < b->npatch; i++) {
		struct sim_bpf_patch *p = &b->patch[i];
		int jt = 0, jf = 0;
		if (p->jt_label >= 0) {
			if (p->jt_label >= b->nlabels || b->label[p->jt_label] < 0)
				return -1;
			jt = b->label[p->jt_label] - (p->insn + 1);
			if (jt < 0 || jt > 255)
				return -1;
		}
		if (p->jf_label >= 0) {
			if (p->jf_label >= b->nlabels || b->label[p->jf_label] < 0)
				return -1;
			jf = b->label[p->jf_label] - (p->insn + 1);
			if (jf < 0 || jf > 255)
				return -1;
		}
		b->code[p->insn].jt = (uint8_t)jt;
		b->code[p->insn].jf = (uint8_t)jf;
	}
	return 0;
}

static inline int sim_attach_filter_multi(int fd, const uint8_t *aps, int nap,
					  const uint8_t first[6], const uint8_t last[6])
{
	if (nap < 1 || nap > 8)
		return -1;
	struct sim_bpf_builder b = {0};
	int reject = sim_bpf_label(&b);
	int accept = sim_bpf_label(&b);
	int check_tail = sim_bpf_label(&b);
	int unicast = sim_bpf_label(&b);
	int suffix = sim_bpf_label(&b);
	int check_bcast = sim_bpf_label(&b);
	int check_mcast = sim_bpf_label(&b);

	/* X = radiotap header length. */
	sim_bpf_stmt(&b, BPF_LD | BPF_B | BPF_ABS, 3);
	sim_bpf_stmt(&b, BPF_ALU | BPF_LSH | BPF_K, 8);
	sim_bpf_stmt(&b, BPF_MISC | BPF_TAX, 0);
	sim_bpf_stmt(&b, BPF_LD | BPF_B | BPF_ABS, 2);
	sim_bpf_stmt(&b, BPF_ALU | BPF_OR | BPF_X, 0);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JGE | BPF_K, 8, -1, reject);
	sim_bpf_stmt(&b, BPF_MISC | BPF_TAX, 0);

	for (int i = 0; i < nap; i++) {
		int skip = (i == nap - 1) ? reject : sim_bpf_label(&b);
		sim_bpf_stmt(&b, BPF_LD | BPF_W | BPF_IND, 10);
		sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, mac_word(aps + i * 6), -1, skip);
		sim_bpf_stmt(&b, BPF_LD | BPF_H | BPF_IND, 14);
		sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K,
			    (uint32_t)((aps[i * 6 + 4] << 8) | aps[i * 6 + 5]), check_tail, skip);
		if (i != nap - 1)
			sim_bpf_place(&b, skip);
	}

	sim_bpf_place(&b, check_tail);
	/* Auth, assoc response, disassoc and deauth go to unicast only. */
	sim_bpf_stmt(&b, BPF_LD | BPF_B | BPF_IND, 0);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 0xb0, unicast, -1);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 0x10, unicast, -1);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 0xa0, unicast, -1);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 0xc0, unicast, -1);
	/* Data or QoS data, From DS. */
	sim_bpf_stmt(&b, BPF_ALU | BPF_AND | BPF_K, 0x7f);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 0x08, -1, reject);
	sim_bpf_stmt(&b, BPF_LD | BPF_B | BPF_IND, 1);
	sim_bpf_stmt(&b, BPF_ALU | BPF_AND | BPF_K, 0x03);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 2, -1, reject);
	/* Exact broadcast, IPv6 all-nodes, or our solicited-node range. */
	sim_bpf_stmt(&b, BPF_LD | BPF_H | BPF_IND, 4);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 0xffff, check_bcast, -1);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 0x3333, check_mcast, unicast);

	sim_bpf_place(&b, check_bcast);
	sim_bpf_stmt(&b, BPF_LD | BPF_W | BPF_IND, 6);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 0xffffffff, accept, reject);

	sim_bpf_place(&b, check_mcast);
	sim_bpf_stmt(&b, BPF_LD | BPF_W | BPF_IND, 6);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, 1, accept, -1);
	sim_bpf_stmt(&b, BPF_ALU | BPF_AND | BPF_K, 0xffff0000);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K,
		    0xff000000u | ((uint32_t)first[3] << 16), suffix, reject);

	sim_bpf_place(&b, unicast);
	sim_bpf_stmt(&b, BPF_LD | BPF_W | BPF_IND, 4);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JEQ | BPF_K, mac_word(first), -1, reject);

	sim_bpf_place(&b, suffix);
	sim_bpf_stmt(&b, BPF_LD | BPF_H | BPF_IND, 8);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JGE | BPF_K,
		    (uint32_t)((first[4] << 8) | first[5]), -1, reject);
	sim_bpf_jmp(&b, BPF_JMP | BPF_JGT | BPF_K,
		    (uint32_t)((last[4] << 8) | last[5]), reject, accept);

	sim_bpf_place(&b, reject);
	sim_bpf_stmt(&b, BPF_RET | BPF_K, 0);
	sim_bpf_place(&b, accept);
	sim_bpf_stmt(&b, BPF_RET | BPF_K, 0xffff);

	if (sim_bpf_finish(&b) < 0)
		return -1;
	struct sock_fprog prog = { .len = (unsigned short)b.n, .filter = b.code };
	return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
}

static inline int sim_attach_filter(int fd, const uint8_t ap[6],
				    const uint8_t first[6], const uint8_t last[6])
{
	const uint8_t aps[6] = { ap[0], ap[1], ap[2], ap[3], ap[4], ap[5] };
	return sim_attach_filter_multi(fd, aps, 1, first, last);
}

/* TX rate selection for radiotap injection. HE is carried in the VHT
 * field with MCS 10/11; the mt76 bench patch recognizes those as HE SU. */
enum sim_rt_mode {
	SIM_RT_NONE,
	SIM_RT_LEGACY,
	SIM_RT_HT,
	SIM_RT_VHT,
	SIM_RT_HE,
};

struct sim_tx_rate {
	enum sim_rt_mode mode;
	uint8_t value; /* legacy Mb/s or MCS index */
	uint8_t nss;
	uint8_t bw;    /* 0 = 20 MHz, 1 = 40 MHz, 2 = 80 MHz */
	uint8_t sgi;
};

#define SIM_TX_RADIOTAP_MAX 20

/* Unicast data can use the higher data rate; management and group frames
 * stay on the basic/legacy rate. */
static inline int sim_is_unicast_data(const uint8_t *frame, int len)
{
	return len >= 24 && (frame[0] & 0x0c) == 0x08 && !(frame[4] & 1);
}

static inline int sim_tx_radiotap(uint8_t buf[SIM_TX_RADIOTAP_MAX],
				  const struct sim_tx_rate *rate)
{
	memset(buf, 0, SIM_TX_RADIOTAP_MAX);
	if (rate->mode == SIM_RT_LEGACY) {
		buf[2] = 9;
		buf[4] = 1 << 2; /* IEEE80211_RADIOTAP_RATE */
		buf[8] = (uint8_t)(2 * rate->value);
	} else if (rate->mode == SIM_RT_HT) {
		buf[2] = 11;
		buf[6] = 1 << 3; /* bit 19: IEEE80211_RADIOTAP_MCS */
		buf[8] = 0x17;   /* HAVE_BW | HAVE_MCS | HAVE_GI | HAVE_FEC */
		buf[9] = (uint8_t)((rate->bw ? 1 : 0) | (rate->sgi ? 0x04 : 0));
		buf[10] = rate->value;
	} else if (rate->mode == SIM_RT_VHT || rate->mode == SIM_RT_HE) {
		buf[2] = SIM_TX_RADIOTAP_MAX;
		buf[6] = 1 << 5; /* bit 21: IEEE80211_RADIOTAP_VHT */
		buf[8] = 0x44;   /* VHT_KNOWN_GI | VHT_KNOWN_BANDWIDTH */
		buf[10] = rate->sgi ? 0x04 : 0;
		buf[11] = rate->bw == 2 ? 4 : rate->bw == 1 ? 1 : 0;
		buf[12] = (uint8_t)((rate->value << 4) | (rate->nss & 0x0f));
	} else {
		buf[2] = 8;
	}
	return buf[2];
}

/* Locate Flags after extended present words and optional aligned TSFT. */
static inline int sim_strip_radiotap(const uint8_t *buf, int n, const uint8_t **frame)
{
	if (n < 8 || buf[0] != 0) return 0;
	int len = buf[2] | (buf[3] << 8);
	if (len < 8 || len > n) return 0;
	int pos = 8;
	while (buf[pos - 1] & 0x80) {
		pos += 4;
		if (pos > len) return 0;
	}
	if (buf[4] & 2) {
		if (buf[4] & 1) pos = ((pos + 7) & ~7) + 8;
		if (pos >= len || (buf[pos] & 0x40)) return 0; /* bad FCS */
		if (buf[pos] & 0x10) n -= 4;
	}
	if (n - len < 24) return 0;
	*frame = buf + len;
	return n - len;
}

#endif

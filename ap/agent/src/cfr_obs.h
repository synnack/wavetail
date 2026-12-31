/*
 * wavetail-agent - ath12k CFR relay record parser.
 *
 * The ath12k CFR driver writes fixed packed records to relayfs:
 *   ath12k_csi_cfr_header (metadata version 9 / enhanced layout)
 *   + CFR payload (meta.length bytes)
 *   + 0xBEAFDEAD end magic
 * The metadata already contains the peer MAC, centre frequency and
 * per-chain phase, so no raw I/Q decoding is required for a two-chain
 * bearing. Kept pure/header-only for host tests (tests/bearing_obs_test.c).
 *
 * Layout matches drivers/net/wireless/ath/ath12k/cfr.h in the OpenWrt
 * qca-wifi-7 mac80211 feed (BSD-3-Clause-Clear).
 */
#ifndef WAVETAIL_CFR_OBS_H
#define WAVETAIL_CFR_OBS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "bearing_obs.h"

#define WAVETAIL_CFR_START_MAGIC 0xDEADBEAFu
#define WAVETAIL_CFR_END_MAGIC 0xBEAFDEADu

struct wavetail_cfr_enh_metadata {
	uint8_t status;
	uint8_t capture_bw;
	uint8_t channel_bw;
	uint8_t phy_mode;
	uint16_t prim20_chan;
	uint16_t center_freq1;
	uint16_t center_freq2;
	uint8_t capture_mode;
	uint8_t capture_type;
	uint8_t sts_count;
	uint8_t num_rx_chain;
	uint64_t timestamp;
	uint32_t length;
	uint8_t is_mu_ppdu;
	uint8_t num_mu_users;
	union {
		uint8_t su_peer_addr[6];
		uint8_t mu_peer_addr[37][6];
	} peer_addr;
	uint32_t chain_rssi[8];
	uint16_t chain_phase[8];
	uint32_t cfo_measurement;
	uint8_t agc_gain[8];
	uint32_t rx_start_ts;
	uint16_t mcs_rate;
	uint16_t gi_type;
	uint8_t sig_info[8];
	uint8_t agc_gain_tbl_index[8];
} __attribute__((packed));

struct wavetail_cfr_header {
	uint32_t start_magic_num;
	uint32_t vendorid;
	uint8_t cfr_metadata_version;
	uint8_t cfr_data_version;
	uint8_t chip_type;
	uint8_t platform_type;
	uint32_t cfr_metadata_len;
	uint64_t host_real_ts;
	struct wavetail_cfr_enh_metadata meta;
} __attribute__((packed));

_Static_assert(sizeof(struct wavetail_cfr_enh_metadata) == 334,
	       "ath12k CFR metadata v9 layout mismatch");
_Static_assert(sizeof(struct wavetail_cfr_header) == 358,
	       "ath12k CFR header layout mismatch");

static inline bool cfr_obs_parse(const uint8_t *buf, size_t len,
				 const uint8_t target_mac[6],
				 int32_t *phase_mdeg,
				 uint32_t *sigma_mdeg,
				 uint32_t *freq_mhz)
{
	if (!buf || !target_mac || !phase_mdeg || !sigma_mdeg || !freq_mhz)
		return false;
	if (len < sizeof(struct wavetail_cfr_header))
		return false;
	struct wavetail_cfr_header h;
	memcpy(&h, buf, sizeof(h));
	if (h.start_magic_num != WAVETAIL_CFR_START_MAGIC)
		return false;
	if (h.cfr_metadata_version != 9)
		return false;
	if (h.cfr_metadata_len < sizeof(struct wavetail_cfr_enh_metadata))
		return false;
	if (h.meta.is_mu_ppdu)
		return false;
	if (h.meta.length > len - sizeof(h) - 4u)
		return false;
	uint32_t end_magic;
	memcpy(&end_magic, buf + sizeof(h) + h.meta.length, 4);
	if (end_magic != WAVETAIL_CFR_END_MAGIC)
		return false;
	if (memcmp(h.meta.peer_addr.su_peer_addr, target_mac, 6) != 0)
		return false;
	if ((h.meta.num_rx_chain & 3u) != 3u)
		return false;
	uint32_t freq = h.meta.center_freq1 ? h.meta.center_freq1
					    : h.meta.prim20_chan;
	if (freq < 2400u || freq > 7125u)
		return false;
	if (!bearing_phase_from_cfr_chains(h.meta.chain_phase[0],
					   h.meta.chain_phase[1],
					   phase_mdeg, sigma_mdeg))
		return false;
	*freq_mhz = freq;
	return bearing_obs_valid(*phase_mdeg, *sigma_mdeg, *freq_mhz);
}

/* Extract the next complete matching CFR record from an accumulating relay
 * stream buffer. On malformed/irrelevant complete records it consumes and
 * retries; a partial record is left buffered for the next read. */
static inline bool cfr_obs_take_record(uint8_t *buf, size_t *len, size_t cap,
				       const uint8_t target_mac[6],
				       int32_t *phase_mdeg,
				       uint32_t *sigma_mdeg,
				       uint32_t *freq_mhz)
{
	if (!buf || !len || !target_mac || !phase_mdeg || !sigma_mdeg ||
	    !freq_mhz)
		return false;
	for (;;) {
		if (*len < 4)
			return false;
		size_t off = 0;
		while (off + 4 <= *len) {
			uint32_t magic;
			memcpy(&magic, buf + off, 4);
			if (magic == WAVETAIL_CFR_START_MAGIC)
				break;
			off++;
		}
		if (off) {
			memmove(buf, buf + off, *len - off);
			*len -= off;
			if (*len < 4)
				return false;
		}
		if (*len < sizeof(struct wavetail_cfr_header))
			return false;
		struct wavetail_cfr_header h;
		memcpy(&h, buf, sizeof(h));
		uint64_t total = sizeof(h) + (uint64_t)h.meta.length + 4u;
		if (total > cap) {
			memmove(buf, buf + 4, *len - 4);
			*len -= 4;
			continue;
		}
		if (*len < total)
			return false;
		uint32_t end_magic;
		memcpy(&end_magic, buf + sizeof(h) + h.meta.length, 4);
		if (end_magic != WAVETAIL_CFR_END_MAGIC) {
			memmove(buf, buf + 4, *len - 4);
			*len -= 4;
			continue;
		}
		bool match = cfr_obs_parse(buf, (size_t)total, target_mac,
					   phase_mdeg, sigma_mdeg, freq_mhz);
		memmove(buf, buf + total, *len - (size_t)total);
		*len -= (size_t)total;
		if (match)
			return true;
	}
}

#endif /* WAVETAIL_CFR_OBS_H */

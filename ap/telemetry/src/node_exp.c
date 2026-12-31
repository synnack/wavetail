/*
 * Node exporter
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#define _GNU_SOURCE
#include <net/if.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <stdarg.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>
#include <linux/if_ether.h>
#include <arpa/inet.h>
#include <sys/epoll.h>
#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/family.h>
#include <netlink/genl/ctrl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <libubus.h>
#include <libubox/blobmsg.h>
#include <libubox/ustream.h>
#include <libubox/uloop.h>

#include "nl80211.h"

#define ROOTPAGE  "<html><head><title>Metrics exporter</title></head><body><ul><li><a href=\"/metrics\">metrics</a></li></ul></body></html>"
#define NOT_FOUND_ERROR "<html><head><title>Document not found</title></head><body><h1>404 - Document not found</h1></body></html>"
#define UNUSED(x) (void)(x)

#define BIT(x) (1ULL<<(x))


#define WAVETAIL_MAX_IFACES 64

struct client_context {
	FILE *stream;
	int nl80211_id;
	struct nl_sock *nls;
	int if_count;
	uint32_t if_index[WAVETAIL_MAX_IFACES];
	uint32_t if_num_sta[WAVETAIL_MAX_IFACES];
};

static int finish_handler(struct nl_msg *msg, void *arg)
{
	UNUSED(msg);
	int *err = arg;
	*err = 0;
	return NL_SKIP;
}

static int survey_dump_handler(struct nl_msg *msg, void *arg)
{
	struct nlattr *tb[NL80211_ATTR_MAX + 1];
	struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
	struct nlattr *sinfo[NL80211_SURVEY_INFO_MAX + 1];
	struct client_context *ctx = (struct client_context *)arg;
	FILE *stream = ctx->stream;

	static struct nla_policy survey_policy[NL80211_SURVEY_INFO_MAX + 1] = {
		[NL80211_SURVEY_INFO_FREQUENCY] = { .type = NLA_U32 },
		[NL80211_SURVEY_INFO_NOISE] = { .type = NLA_U8 },
	};

	nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
		  genlmsg_attrlen(gnlh, 0), NULL);

	char dev[IFNAMSIZ];
	if_indextoname(nla_get_u32(tb[NL80211_ATTR_IFINDEX]), dev);

	if (!tb[NL80211_ATTR_SURVEY_INFO]) {
		fprintf(stderr, "survey data missing!\n");
		return NL_SKIP;
	}

	if (nla_parse_nested(sinfo, NL80211_SURVEY_INFO_MAX,
			     tb[NL80211_ATTR_SURVEY_INFO],
			     survey_policy)) {
		fprintf(stderr, "failed to parse nested attributes!\n");
		return NL_SKIP;
	}
	bool active_freq = 0;
	uint32_t cur_freq = 0;
	if (sinfo[NL80211_SURVEY_INFO_FREQUENCY]) {
		if (sinfo[NL80211_SURVEY_INFO_IN_USE]) {
			active_freq = 1;
		}
		cur_freq = nla_get_u32(sinfo[NL80211_SURVEY_INFO_FREQUENCY]);
	} else {
		return NL_SKIP;
	}
	if (sinfo[NL80211_SURVEY_INFO_NOISE]) {
		fprintf(stream, "wlan_survey_channel_noise_dbm{device=\"%s\",frequency=%u} %d\n",
				dev, cur_freq, (int8_t)nla_get_u8(sinfo[NL80211_SURVEY_INFO_NOISE]));
	}
	if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME]) {
		fprintf(stream, "wlan_survey_channel_active_ms{device=\"%s\",frequency=%u} %ju\n",
				dev, cur_freq, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME]));
	}
	if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_BUSY]) {
		fprintf(stream, "wlan_survey_channel_busy_ms{device=\"%s\",frequency=%u} %ju\n",
				dev, cur_freq, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_BUSY]));
	}
	if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_EXT_BUSY]) {
		fprintf(stream, "wlan_survey_channel_ext_busy_ms{device=\"%s\",frequency=%u} %ju\n",
				dev, cur_freq, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_EXT_BUSY]));
	}
	if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_RX]) {
		fprintf(stream,"wlan_survey_channel_rx_time_ms{device=\"%s\",frequency=%u} %ju\n",
				dev, cur_freq, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_RX]));
	}
	if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_TX]) {
		fprintf(stream, "wlan_survey_channel_tx_time_ms{device=\"%s\",frequency=%u} %ju\n",
				dev, cur_freq, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_TX]));
	}
	if (sinfo[NL80211_SURVEY_INFO_TIME_SCAN]) {
		fprintf(stream, "wlan_survey_channel_scan_ms{device=\"%s\",frequency=%u} %ju\n",
				dev, cur_freq, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_TIME_SCAN]));
	}
	if (active_freq) {
		fprintf(stream, "wlan_active_frequency{device=\"%s\"} %ju\n",
				dev, (uintmax_t)cur_freq);
		if (sinfo[NL80211_SURVEY_INFO_NOISE]) {
			fprintf(stream, "wlan_active_channel_noise_dbm{device=\"%s\"} %d\n",
					dev, (int8_t)nla_get_u8(sinfo[NL80211_SURVEY_INFO_NOISE]));
		}
		if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME]) {
			fprintf(stream, "wlan_active_channel_active_ms{device=\"%s\"} %ju\n",
					dev, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME]));
		}
		if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_BUSY]) {
			fprintf(stream, "wlan_active_channel_busy_ms{device=\"%s\"} %ju\n",
					dev, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_BUSY]));
		}
		if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_EXT_BUSY]) {
			fprintf(stream, "wlan_active_channel_ext_busy_ms{device=\"%s\"} %ju\n",
					dev, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_EXT_BUSY]));
		}
		if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_RX]) {
			fprintf(stream,"wlan_active_channel_rx_time_ms{device=\"%s\"} %ju\n",
					dev, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_RX]));
		}
		if (sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_TX]) {
			fprintf(stream, "wlan_active_channel_tx_time_ms{device=\"%s\"} %ju\n",
					dev, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_CHANNEL_TIME_TX]));
		}
		if (sinfo[NL80211_SURVEY_INFO_TIME_SCAN]) {
			fprintf(stream, "wlan_active_channel_scan_ms{device=\"%s\"} %ju\n",
					dev, (uintmax_t)nla_get_u64(sinfo[NL80211_SURVEY_INFO_TIME_SCAN]));
		}
	}
	return NL_SKIP;
}

static void print_bss_param(struct nlattr *bss_param_attr, FILE *stream, const char *dev, const char *sta)
{
	struct nlattr *info[NL80211_STA_BSS_PARAM_MAX + 1];
	static struct nla_policy bss_policy[NL80211_STA_BSS_PARAM_MAX + 1] = {
		[NL80211_STA_BSS_PARAM_CTS_PROT] = { .type = NLA_FLAG },
		[NL80211_STA_BSS_PARAM_SHORT_PREAMBLE] = { .type = NLA_FLAG },
		[NL80211_STA_BSS_PARAM_SHORT_SLOT_TIME] = { .type = NLA_FLAG },
		[NL80211_STA_BSS_PARAM_DTIM_PERIOD] = { .type = NLA_U8 },
		[NL80211_STA_BSS_PARAM_BEACON_INTERVAL] = { .type = NLA_U16 },
	};

	if (nla_parse_nested(info, NL80211_STA_BSS_PARAM_MAX,
			     bss_param_attr, bss_policy)) {
		printf("failed to parse nested bss param attributes!");
	}

	if (info[NL80211_STA_BSS_PARAM_DTIM_PERIOD]) {
		fprintf(stream, "wlan_station_bss_dtim_period{device=\"%s\",station=\"%s\"} %u\n",
				dev, sta, nla_get_u8(info[NL80211_STA_BSS_PARAM_DTIM_PERIOD]));
	}
	if (info[NL80211_STA_BSS_PARAM_BEACON_INTERVAL]) {
		fprintf(stream, "wlan_station_bss_beacon_interval{device=\"%s\",station=\"%s\"} %u\n",
				dev, sta, nla_get_u16(info[NL80211_STA_BSS_PARAM_BEACON_INTERVAL]));
	}
	if (info[NL80211_STA_BSS_PARAM_CTS_PROT]) {
		fprintf(stream, "wlan_station_bss_cts_protection{device=\"%s\",station=\"%s\"} %u\n",
				dev, sta, nla_get_u16(info[NL80211_STA_BSS_PARAM_CTS_PROT]));
	}
	if (info[NL80211_STA_BSS_PARAM_SHORT_PREAMBLE]) {
		fprintf(stream, "wlan_station_bss_short_preamble{device=\"%s\",station=\"%s\"} %u\n",
				dev, sta, nla_get_u16(info[NL80211_STA_BSS_PARAM_SHORT_PREAMBLE]));
	}
	if (info[NL80211_STA_BSS_PARAM_SHORT_SLOT_TIME]) {
		fprintf(stream, "wlan_station_bss_short_slot_time{device=\"%s\",station=\"%s\"} %u\n",
				dev, sta, nla_get_u16(info[NL80211_STA_BSS_PARAM_SHORT_SLOT_TIME]));
	}
}

static void print_tid_stats(struct nlattr *tid_stats_attr, FILE *stream, const char *dev, const char *sta)
{
	struct nlattr *stats_info[NL80211_TID_STATS_MAX + 1], *tidattr;
	static struct nla_policy stats_policy[NL80211_TID_STATS_MAX + 1] = {
		[NL80211_TID_STATS_RX_MSDU] = { .type = NLA_U64 },
		[NL80211_TID_STATS_TX_MSDU] = { .type = NLA_U64 },
		[NL80211_TID_STATS_TX_MSDU_RETRIES] = { .type = NLA_U64 },
		[NL80211_TID_STATS_TX_MSDU_FAILED] = { .type = NLA_U64 },
	};
	int rem, i = 0;

	nla_for_each_nested(tidattr, tid_stats_attr, rem) {
		if (nla_parse_nested(stats_info, NL80211_TID_STATS_MAX,
				     tidattr, stats_policy)) {
			fprintf(stderr, "failed to parse nested stats attributes!");
			return;
		}
		if (stats_info[NL80211_TID_STATS_RX_MSDU]) {
			fprintf(stream, "wlan_station_tid_rx_msdu{device=\"%s\",station=\"%s\",tid=%d} %ju\n",
					dev, sta, i, (uintmax_t)nla_get_u64(stats_info[NL80211_TID_STATS_RX_MSDU]));
		}
		if (stats_info[NL80211_TID_STATS_TX_MSDU]) {
			fprintf(stream, "wlan_station_tid_tx_msdu{device=\"%s\",station=\"%s\",tid=%d} %ju\n",
					dev, sta, i, (uintmax_t)nla_get_u64(stats_info[NL80211_TID_STATS_TX_MSDU]));
		}
		if (stats_info[NL80211_TID_STATS_TX_MSDU_RETRIES]) {
			fprintf(stream, "wlan_station_tid_tx_msdu_retries{device=\"%s\",station=\"%s\",tid=%d} %ju\n",
					dev, sta, i, (uintmax_t)nla_get_u64(stats_info[NL80211_TID_STATS_TX_MSDU_RETRIES]));
		}
		if (stats_info[NL80211_TID_STATS_TX_MSDU_FAILED]) {
			fprintf(stream, "wlan_station_tid_tx_msdu_failed{device=\"%s\",station=\"%s\",tid=%d} %ju\n",
					dev, sta, i, (uintmax_t)nla_get_u64(stats_info[NL80211_TID_STATS_TX_MSDU_FAILED]));
		}
		i++;
	}
}

static void print_bitrate(struct nlattr *bitrate_attr, const char *direction, FILE *stream, const char *dev, const char *sta)
{
	struct nlattr *rinfo[NL80211_RATE_INFO_MAX + 1];
	static struct nla_policy rate_policy[NL80211_RATE_INFO_MAX + 1] = {
		[NL80211_RATE_INFO_BITRATE] = { .type = NLA_U16 },
		[NL80211_RATE_INFO_BITRATE32] = { .type = NLA_U32 },
		[NL80211_RATE_INFO_MCS] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_VHT_MCS] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_40_MHZ_WIDTH] = { .type = NLA_FLAG },
		[NL80211_RATE_INFO_SHORT_GI] = { .type = NLA_FLAG },
		[NL80211_RATE_INFO_HE_MCS] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_HE_NSS] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_HE_GI] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_HE_DCM] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_HE_RU_ALLOC] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_EHT_MCS] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_EHT_NSS] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_EHT_GI] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_EHT_RU_ALLOC] = { .type = NLA_U8 },
		[NL80211_RATE_INFO_320_MHZ_WIDTH] = { .type = NLA_FLAG },
	};

	if (nla_parse_nested(rinfo, NL80211_RATE_INFO_MAX,
			     bitrate_attr, rate_policy)) {
		fprintf(stderr, "failed to parse nested rate attributes!");
		return;
	}

	if (rinfo[NL80211_RATE_INFO_BITRATE32]) {
		fprintf(stream, "wlan_station_%s_bitrate{device=\"%s\",station=\"%s\"} %ju\n",
				direction, dev, sta, (uintmax_t)nla_get_u32(rinfo[NL80211_RATE_INFO_BITRATE32]) * 100000);
	} else if (rinfo[NL80211_RATE_INFO_BITRATE]) {
		fprintf(stream, "wlan_station_%s_bitrate{device=\"%s\",station=\"%s\"} %ju\n",
				direction, dev, sta, (uintmax_t)nla_get_u16(rinfo[NL80211_RATE_INFO_BITRATE]) * 100000);
	}
	if (rinfo[NL80211_RATE_INFO_MCS]) {
		fprintf(stream, "wlan_station_%s_bitrate_mcs{device=\"%s\",station=\"%s\"} %ju\n",
				direction, dev, sta, (uintmax_t)nla_get_u8(rinfo[NL80211_RATE_INFO_MCS]));
	}
	if (rinfo[NL80211_RATE_INFO_VHT_MCS]) {
		fprintf(stream, "wlan_station_%s_bitrate_vht_mcs{device=\"%s\",station=\"%s\"} %ju\n",
				direction, dev, sta, (uintmax_t)nla_get_u8(rinfo[NL80211_RATE_INFO_VHT_MCS]));
	}
	uint16_t channel_width;
	if (rinfo[NL80211_RATE_INFO_320_MHZ_WIDTH]) {
		channel_width = 320;
	} else if (rinfo[NL80211_RATE_INFO_160_MHZ_WIDTH]) {
		channel_width = 160;
	} else if (rinfo[NL80211_RATE_INFO_80P80_MHZ_WIDTH]) {
		channel_width = 160; /* FIXME: Need way of telling controller that this is 80+80, not 160
		                             But then again.. nobody should be using 160MHz wide channels anyway */
	} else if (rinfo[NL80211_RATE_INFO_80_MHZ_WIDTH]) {
		channel_width = 80;
	} else if (rinfo[NL80211_RATE_INFO_40_MHZ_WIDTH]) {
		channel_width = 40;
	} else {
		channel_width = 20;
	}
	fprintf(stream, "wlan_station_%s_bitrate_channel_width{device=\"%s\",station=\"%s\"} %u\n",
			direction, dev, sta, channel_width);

	fprintf(stream, "wlan_station_%s_bitrate_short_gi{device=\"%s\",station=\"%s\"} %d\n",
			direction, dev, sta, rinfo[NL80211_RATE_INFO_SHORT_GI] ? 1 : 0);

	if (rinfo[NL80211_RATE_INFO_VHT_NSS]) {
		fprintf(stream, "wlan_station_%s_bitrate_vht_nss{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_VHT_NSS]));
	}
	if (rinfo[NL80211_RATE_INFO_HE_MCS])
		fprintf(stream, "wlan_station_%s_bitrate_he_mcs{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_HE_MCS]));
	if (rinfo[NL80211_RATE_INFO_HE_NSS])
		fprintf(stream, "wlan_station_%s_bitrate_he_nss{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_HE_NSS]));
	if (rinfo[NL80211_RATE_INFO_HE_GI])
		fprintf(stream, "wlan_station_%s_bitrate_he_gi{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_HE_GI]));
	if (rinfo[NL80211_RATE_INFO_HE_DCM])
		fprintf(stream, "wlan_station_%s_bitrate_he_dcm{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_HE_DCM]));
	if (rinfo[NL80211_RATE_INFO_HE_RU_ALLOC])
		fprintf(stream, "wlan_station_%s_bitrate_he_ru_alloc{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_HE_RU_ALLOC]));
	if (rinfo[NL80211_RATE_INFO_EHT_MCS])
		fprintf(stream, "wlan_station_%s_bitrate_eht_mcs{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_EHT_MCS]));
	if (rinfo[NL80211_RATE_INFO_EHT_NSS])
		fprintf(stream, "wlan_station_%s_bitrate_eht_nss{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_EHT_NSS]));
	if (rinfo[NL80211_RATE_INFO_EHT_GI])
		fprintf(stream, "wlan_station_%s_bitrate_eht_gi{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_EHT_GI]));
	if (rinfo[NL80211_RATE_INFO_EHT_RU_ALLOC])
		fprintf(stream, "wlan_station_%s_bitrate_eht_ru_alloc{device=\"%s\",station=\"%s\"} %u\n",
				direction, dev, sta, nla_get_u8(rinfo[NL80211_RATE_INFO_EHT_RU_ALLOC]));
}


static void print_chain_signal(struct nlattr *attr_list, const char *metric_name, FILE *stream, const char *dev, const char *sta)
{
	struct nlattr *attr;
	int i = 0, rem;

	if (!attr_list)
		return;

	nla_for_each_nested(attr, attr_list, rem) {
		fprintf(stream, "%s{device=\"%s\",station=\"%s\",chain=%d} %d\n",
			metric_name, dev, sta, i, (int8_t) nla_get_u8(attr));
		i++;
	}
}

static int station_dump_handler(struct nl_msg *msg, void *arg)
{
	struct client_context *ctx = (struct client_context *)arg;
	struct nlattr *tb_msg[NL80211_ATTR_MAX + 1];
	struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
	struct nlattr *sinfo[NL80211_STA_INFO_MAX + 1];
	static struct nla_policy stats_policy[NL80211_STA_INFO_MAX + 1] = {
		[NL80211_STA_INFO_CONNECTED_TIME] = { .type = NLA_U32 },
		[NL80211_STA_INFO_INACTIVE_TIME] = { .type = NLA_U32 },
		[NL80211_STA_INFO_RX_BYTES] = { .type = NLA_U32 },
		[NL80211_STA_INFO_TX_BYTES] = { .type = NLA_U32 },
		[NL80211_STA_INFO_RX_BYTES64] = { .type = NLA_U64 },
		[NL80211_STA_INFO_TX_BYTES64] = { .type = NLA_U64 },
		[NL80211_STA_INFO_RX_PACKETS] = { .type = NLA_U32 },
		[NL80211_STA_INFO_TX_PACKETS] = { .type = NLA_U32 },
		[NL80211_STA_INFO_BEACON_RX] = { .type = NLA_U64},
		[NL80211_STA_INFO_SIGNAL] = { .type = NLA_U8 },
		[NL80211_STA_INFO_T_OFFSET] = { .type = NLA_U64 },
		[NL80211_STA_INFO_TX_BITRATE] = { .type = NLA_NESTED },
		[NL80211_STA_INFO_RX_BITRATE] = { .type = NLA_NESTED },
		[NL80211_STA_INFO_TX_RETRIES] = { .type = NLA_U32 },
		[NL80211_STA_INFO_TX_FAILED] = { .type = NLA_U32 },
		[NL80211_STA_INFO_BEACON_LOSS] = { .type = NLA_U32},
		[NL80211_STA_INFO_RX_DROP_MISC] = { .type = NLA_U64},
		[NL80211_STA_INFO_STA_FLAGS] =
	{ .minlen = sizeof(struct nl80211_sta_flag_update) },
		[NL80211_STA_INFO_CHAIN_SIGNAL] = { .type = NLA_NESTED },
		[NL80211_STA_INFO_CHAIN_SIGNAL_AVG] = { .type = NLA_NESTED },
		[NL80211_STA_INFO_TID_STATS] = { .type = NLA_NESTED },
		[NL80211_STA_INFO_BSS_PARAM] = { .type = NLA_NESTED },
		[NL80211_STA_INFO_RX_DURATION] = { .type = NLA_U64 },
		[NL80211_STA_INFO_RX_MPDUS] = { .type = NLA_U32 },
		[NL80211_STA_INFO_FCS_ERROR_COUNT] = { .type = NLA_U32 },
		[NL80211_STA_INFO_TX_DURATION] = { .type = NLA_U64 },
		[NL80211_STA_INFO_AIRTIME_WEIGHT] = { .type = NLA_U16 },
		[NL80211_STA_INFO_ACK_SIGNAL] = { .type = NLA_U8 },
		[NL80211_STA_INFO_ACK_SIGNAL_AVG] = { .type = NLA_U8 },
		[NL80211_STA_INFO_CONNECTED_TO_AS] = { .type = NLA_U8 },
	};
	nla_parse(tb_msg, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
			genlmsg_attrlen(gnlh, 0), NULL);

	if (!tb_msg[NL80211_ATTR_STA_INFO]) {
		fprintf(stderr, "sta stats missing!\n");
		return NL_SKIP;
	}
	if (nla_parse_nested(sinfo, NL80211_STA_INFO_MAX,
				tb_msg[NL80211_ATTR_STA_INFO],
				stats_policy)) {
		fprintf(stderr, "failed to parse nested attributes!\n");
		return NL_SKIP;
	}
	char dev[IFNAMSIZ];
	if_indextoname(nla_get_u32(tb_msg[NL80211_ATTR_IFINDEX]), dev);

	char sta[ETH_ALEN*3];
	snprintf(sta, ETH_ALEN*3, "%02x:%02x:%02x:%02x:%02x:%02x",
			((uint8_t *)nla_data(tb_msg[NL80211_ATTR_MAC]))[0],
			((uint8_t *)nla_data(tb_msg[NL80211_ATTR_MAC]))[1],
			((uint8_t *)nla_data(tb_msg[NL80211_ATTR_MAC]))[2],
			((uint8_t *)nla_data(tb_msg[NL80211_ATTR_MAC]))[3],
			((uint8_t *)nla_data(tb_msg[NL80211_ATTR_MAC]))[4],
			((uint8_t *)nla_data(tb_msg[NL80211_ATTR_MAC]))[5]);
	FILE *stream = ctx->stream;

	int ifpos = -1;
	for (int i = 0;i < ctx->if_count; i++) {
		if (ctx->if_index[i] == nla_get_u32(tb_msg[NL80211_ATTR_IFINDEX])) {
			ifpos = i;
			break;
		}
	}
	if (ifpos == -1) {
		fprintf(stderr, "Failed to find this interface in the context.\n");
		return NL_SKIP;
	}
	ctx->if_num_sta[ifpos]++;

	if (sinfo[NL80211_STA_INFO_CONNECTED_TIME]) {
		fprintf(stream, "wlan_station_connected_time_s{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_CONNECTED_TIME]));
	}
	if (sinfo[NL80211_STA_INFO_INACTIVE_TIME]) {
		fprintf(stream, "wlan_station_inactive_time_ms{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_INACTIVE_TIME]));
	}
	if (sinfo[NL80211_STA_INFO_RX_BYTES64]) {
		fprintf(stream, "wlan_station_rx_bytes{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u64(sinfo[NL80211_STA_INFO_RX_BYTES64]));
	}
	else if (sinfo[NL80211_STA_INFO_RX_BYTES]) {
		fprintf(stream, "wlan_station_rx_bytes{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_RX_BYTES]));
	}
	if (sinfo[NL80211_STA_INFO_RX_PACKETS]) {
		fprintf(stream, "wlan_station_rx_packets{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_RX_PACKETS]));
	}
	if (sinfo[NL80211_STA_INFO_TX_BYTES64]) {
		fprintf(stream, "wlan_station_tx_bytes{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u64(sinfo[NL80211_STA_INFO_TX_BYTES64]));
	} else if (sinfo[NL80211_STA_INFO_TX_BYTES]) {
		fprintf(stream, "wlan_station_tx_bytes{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_TX_BYTES]));
	}
	if (sinfo[NL80211_STA_INFO_TX_PACKETS]) {
		fprintf(stream, "wlan_station_tx_packets{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_TX_PACKETS]));
	}
	if (sinfo[NL80211_STA_INFO_TX_RETRIES]) {
		fprintf(stream, "wlan_station_tx_retries{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_TX_RETRIES]));
	}
	if (sinfo[NL80211_STA_INFO_TX_FAILED]) {
		fprintf(stream, "wlan_station_tx_failed{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_TX_FAILED]));
	}
	if (sinfo[NL80211_STA_INFO_BEACON_LOSS]) {
		fprintf(stream, "wlan_station_beacon_loss{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_BEACON_LOSS]));
	}
	if (sinfo[NL80211_STA_INFO_BEACON_RX]) {
		fprintf(stream, "wlan_station_rx_beacons{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_BEACON_RX]));
	}
	if (sinfo[NL80211_STA_INFO_RX_DROP_MISC]) {
		fprintf(stream, "wlan_station_rx_drop_misc{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_RX_DROP_MISC]));
	}

	print_chain_signal(sinfo[NL80211_STA_INFO_CHAIN_SIGNAL], "wlan_station_chain_signal_dbm", stream, dev, sta);
	if (sinfo[NL80211_STA_INFO_SIGNAL]) {
		fprintf(stream, "wlan_station_signal_dbm{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, (int8_t)nla_get_u8(sinfo[NL80211_STA_INFO_SIGNAL]));
	}
	print_chain_signal(sinfo[NL80211_STA_INFO_CHAIN_SIGNAL_AVG], "wlan_station_chain_signal_avg_dbm", stream, dev, sta);
	if (sinfo[NL80211_STA_INFO_SIGNAL_AVG]) {
		fprintf(stream, "wlan_station_signal_avg_dbm{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, (int8_t)nla_get_u8(sinfo[NL80211_STA_INFO_SIGNAL_AVG]));
	}

	if (sinfo[NL80211_STA_INFO_BEACON_SIGNAL_AVG]) {
		fprintf(stream, "wlan_station_beacon_signal_avg_dbm{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, (int8_t)nla_get_u8(sinfo[NL80211_STA_INFO_SIGNAL_AVG]));
	}
	if (sinfo[NL80211_STA_INFO_T_OFFSET]) {
		fprintf(stream, "wlan_station_time_offset_ms{device=\"%s\",station=\"%s\"} %jd\n",
				dev, sta, (intmax_t)nla_get_u64(sinfo[NL80211_STA_INFO_T_OFFSET]));
	}

	if (sinfo[NL80211_STA_INFO_TX_BITRATE]) {
		print_bitrate(sinfo[NL80211_STA_INFO_TX_BITRATE], "tx", stream, dev, sta);
	}

	if (sinfo[NL80211_STA_INFO_RX_BITRATE]) {
		print_bitrate(sinfo[NL80211_STA_INFO_RX_BITRATE], "rx", stream, dev, sta);
	}

	if (sinfo[NL80211_STA_INFO_RX_DURATION]) {
		fprintf(stream, "wlan_station_rx_duration{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u64(sinfo[NL80211_STA_INFO_RX_DURATION]));
	}
	if (sinfo[NL80211_STA_INFO_TX_DURATION]) {
		fprintf(stream, "wlan_station_tx_duration{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u64(sinfo[NL80211_STA_INFO_TX_DURATION]));
	}
	if (sinfo[NL80211_STA_INFO_RX_MPDUS]) {
		fprintf(stream, "wlan_station_rx_mpdus{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_RX_MPDUS]));
	}
	if (sinfo[NL80211_STA_INFO_FCS_ERROR_COUNT]) {
		fprintf(stream, "wlan_station_fcs_error_count{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_FCS_ERROR_COUNT]));
	}
	if (sinfo[NL80211_STA_INFO_AIRTIME_WEIGHT]) {
		fprintf(stream, "wlan_station_airtime_weight{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u16(sinfo[NL80211_STA_INFO_AIRTIME_WEIGHT]));
	}
	if (sinfo[NL80211_STA_INFO_ACK_SIGNAL]) {
		fprintf(stream, "wlan_station_ack_signal_dbm{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, (int8_t)nla_get_u8(sinfo[NL80211_STA_INFO_ACK_SIGNAL]));
	}
	if (sinfo[NL80211_STA_INFO_ACK_SIGNAL_AVG]) {
		fprintf(stream, "wlan_station_ack_signal_avg_dbm{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, (int8_t)nla_get_u8(sinfo[NL80211_STA_INFO_ACK_SIGNAL_AVG]));
	}
	if (sinfo[NL80211_STA_INFO_CONNECTED_TO_AS]) {
		fprintf(stream, "wlan_station_connected_to_as{device=\"%s\",station=\"%s\"} %u\n",
				dev, sta, nla_get_u8(sinfo[NL80211_STA_INFO_CONNECTED_TO_AS]));
	}

	if (sinfo[NL80211_STA_INFO_EXPECTED_THROUGHPUT]) {
		fprintf(stream, "wlan_station_expected_throughput{device=\"%s\",station=\"%s\"} %ju\n",
				dev, sta, (uintmax_t)nla_get_u32(sinfo[NL80211_STA_INFO_EXPECTED_THROUGHPUT]) * 1000);
	}

	if (sinfo[NL80211_STA_INFO_STA_FLAGS]) {
		struct nl80211_sta_flag_update *sta_flags = (struct nl80211_sta_flag_update *)
			    nla_data(sinfo[NL80211_STA_INFO_STA_FLAGS]);

		fprintf(stream, "wlan_station_authorized{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, !!(sta_flags->set & BIT(NL80211_STA_FLAG_AUTHORIZED)));
		fprintf(stream, "wlan_station_authenticated{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, !!(sta_flags->set & BIT(NL80211_STA_FLAG_AUTHENTICATED)));
		fprintf(stream, "wlan_station_associated{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, !!(sta_flags->set & BIT(NL80211_STA_FLAG_ASSOCIATED)));
		fprintf(stream, "wlan_station_short_preamble{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, !!(sta_flags->set & BIT(NL80211_STA_FLAG_SHORT_PREAMBLE)));
		fprintf(stream, "wlan_station_wme{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, !!(sta_flags->set & BIT(NL80211_STA_FLAG_WME)));
		fprintf(stream, "wlan_station_mfp{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, !!(sta_flags->set & BIT(NL80211_STA_FLAG_MFP)));
		fprintf(stream, "wlan_station_tdls_peer{device=\"%s\",station=\"%s\"} %d\n",
				dev, sta, !!(sta_flags->set & BIT(NL80211_STA_FLAG_TDLS_PEER)));
	}

	if (sinfo[NL80211_STA_INFO_TID_STATS]) {
		print_tid_stats(sinfo[NL80211_STA_INFO_TID_STATS], stream, dev, sta);
	}
	if (sinfo[NL80211_STA_INFO_BSS_PARAM]) {
		print_bss_param(sinfo[NL80211_STA_INFO_BSS_PARAM], stream, dev, sta);
	}
	return NL_SKIP;
}


static int list_interface_handler(struct nl_msg *in_msg, void *arg)
{
	struct nlattr *tb_msg[NL80211_ATTR_MAX + 1];
	struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(in_msg));
	struct client_context *ctx = (struct client_context *)arg;

	nla_parse(tb_msg, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
			genlmsg_attrlen(gnlh, 0), NULL);

	if (!tb_msg[NL80211_ATTR_IFINDEX]) {
		return NL_SKIP;
	}
	if (ctx->if_count >= WAVETAIL_MAX_IFACES) {
		return NL_SKIP;
	}
	ctx->if_index[ctx->if_count] = nla_get_u32(tb_msg[NL80211_ATTR_IFINDEX]);
	ctx->if_count++;
	
	char dev[IFNAMSIZ];
	if_indextoname(nla_get_u32(tb_msg[NL80211_ATTR_IFINDEX]), dev);
	if (tb_msg[NL80211_ATTR_WIPHY_TX_POWER_LEVEL]) {
		uint32_t txp = nla_get_u32(tb_msg[NL80211_ATTR_WIPHY_TX_POWER_LEVEL]);
		fprintf(ctx->stream, "wlan_interface_tx_power_dbm{device=\"%s\"} %jd.%ju\n",
				dev, (intmax_t)(txp / 100), (uintmax_t)(txp % 100));
	}

	return NL_SKIP;
}

int show_metrics(FILE *stream) {
	/* Set up the netlink socket */
	struct client_context ctx = {0};
	ctx.stream = stream;
	ctx.nls = nl_socket_alloc();
	if (!ctx.nls) {
		return -ENOLINK;
	}
	nl_socket_set_buffer_size(ctx.nls, 16384, 16384);
	if (genl_connect(ctx.nls)) {
		fprintf(stderr, "Failed to connect to generic netlink.\n");
		nl_socket_free(ctx.nls);
		return -ENOLINK;
	}
	ctx.nl80211_id = genl_ctrl_resolve(ctx.nls, "nl80211");
	if (ctx.nl80211_id < 0) {
		fprintf(stderr, "nl80211 not found.\n");
		nl_socket_free(ctx.nls);
		return -ENOENT;
	}

	struct nl_msg *msg = nlmsg_alloc();
	if (!msg) {
		fprintf(stderr, "Failed to allocate netlink message.\n");
		nl_socket_free(ctx.nls);
		return -ENOMEM;
	}
	struct nl_cb *cb = nl_cb_alloc(NL_CB_CUSTOM);
	if (!cb) {
		fprintf(stderr, "Failed to allocate netlink callback.\n");
		nlmsg_free(msg);
		nl_socket_free(ctx.nls);
		return -ENOMEM;
	}

	/* Send a GET_INTERFACE command */
	nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, list_interface_handler, &ctx);
	genlmsg_put(msg, 0, 0, ctx.nl80211_id, 0, NLM_F_DUMP, NL80211_CMD_GET_INTERFACE, 0);
	nl_send_auto_complete(ctx.nls, msg);

	/* Wait for shit to finish */
	int err = 1;
	nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, finish_handler, &err);
	while (err > 0) {
		int rv = nl_recvmsgs(ctx.nls, cb);
		if (rv != 0) {
			fprintf(stderr, "Failed to receive netlink message: %s", strerror(-rv));

			/* Free the shite */
			nlmsg_free(msg);
			nl_cb_put(cb);
			return rv;
		}
	}

	/* Free the shite */
	nlmsg_free(msg);
	nl_cb_put(cb);

	for (int i = 0; i < ctx.if_count; i++) {
		/* Allocate new message */
		msg = nlmsg_alloc();
		if (!msg) {
			fprintf(stderr, "Failed to allocate netlink message.\n");
			nl_socket_free(ctx.nls);
			return -ENOMEM;
		}
		cb = nl_cb_alloc(NL_CB_CUSTOM);
		if (!cb) {
			fprintf(stderr, "Failed to allocate netlink callback.\n");
			nlmsg_free(msg);
			nl_socket_free(ctx.nls);
			return -ENOMEM;
		}

		/* Send a GET_STATION command */
		nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, station_dump_handler, &ctx);
		genlmsg_put(msg, 0, 0, ctx.nl80211_id, 0, NLM_F_DUMP, NL80211_CMD_GET_STATION, 0);
		nla_put_u32(msg, NL80211_ATTR_IFINDEX, ctx.if_index[i]);
		nl_send_auto_complete(ctx.nls, msg);


		/* Wait for shit to finish */
		err = 1;
		nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, finish_handler, &err);
		while (err > 0) {
			int rv = nl_recvmsgs(ctx.nls, cb);
			if (rv != 0) {
				fprintf(stderr, "Failed to receive netlink message: %s", strerror(-rv));

				/* Free the shite */
				nlmsg_free(msg);
				nl_cb_put(cb);
				return rv;
			}
		}

		/* Free the shite */
		nlmsg_free(msg);
		nl_cb_put(cb);
	
		/* Allocate new message */
		msg = nlmsg_alloc();
		if (!msg) {
			fprintf(stderr, "Failed to allocate netlink message.\n");
			nl_socket_free(ctx.nls);
			return -ENOMEM;
		}
		cb = nl_cb_alloc(NL_CB_CUSTOM);
		if (!cb) {
			fprintf(stderr, "Failed to allocate netlink callback.\n");
			nlmsg_free(msg);
			nl_socket_free(ctx.nls);
			return -ENOMEM;
		}

		/* Send a GET_SURVEY command */
		nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, survey_dump_handler, &ctx);
		genlmsg_put(msg, 0, 0, ctx.nl80211_id, 0, NLM_F_DUMP, NL80211_CMD_GET_SURVEY, 0);
		nla_put_u32(msg, NL80211_ATTR_IFINDEX, ctx.if_index[i]);
		nl_send_auto_complete(ctx.nls, msg);


		/* Wait for shit to finish */
		err = 1;
		nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, finish_handler, &err);
		while (err > 0) {
			int rv = nl_recvmsgs(ctx.nls, cb);
			if (rv != 0) {
				fprintf(stderr, "Failed to receive netlink message: %s", strerror(-rv));

				/* Free the shite */
				nlmsg_free(msg);
				nl_cb_put(cb);
				return rv;
			}
		}

		/* Free the shite */
		nlmsg_free(msg);
		nl_cb_put(cb);
	}
	for (int i = 0; i < ctx.if_count; i++) {
		char dev[IFNAMSIZ];
		if_indextoname(ctx.if_index[i], dev);
		fprintf(stream, "wlan_num_stations{device=\"%s\"} %ju\n",
			dev, (uintmax_t)ctx.if_num_sta[i]);
	}
	nl_socket_free(ctx.nls);
	return 0;
}


/* wavetail-telemetry: single-process libnl collector -> OTLP/HTTP protobuf over mTLS.
 * No inbound HTTP, no fork-per-connection. Initial libnl-only implementation;
 * ubus/11k/event integration is added in the collector rewrite.
 */

struct config {
	char *endpoints[8];
	int endpoint_count;
	char *cert, *key, *ca;
	int interval_ms;
	bool aggregate;
	int aggregate_samples;
	bool report_events;
	int event_interval_ms;
	bool report_logs;
};

struct attr {
	char *k;
	char *v;
};

struct point {
	struct attr *attrs;
	int nattrs;
	double value;
};

struct metric {
	char *name;
	struct point *points;
	int npoints;
	int cap;
};

struct pbuf {
	unsigned char *data;
	size_t len;
	size_t cap;
	int oom;
};

static char *trim(char *s)
{
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
	char *e = s + strlen(s);
	while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) *--e = 0;
	return s;
}

static void strip_comment(char *s)
{
	int in_quote = 0;
	for (char *p = s; *p; p++) {
		if (*p == '"') in_quote = !in_quote;
		else if (*p == '#' && !in_quote) { *p = 0; return; }
	}
}

static char *unquote(char *v)
{
	v = trim(v);
	size_t n = strlen(v);
	if (n >= 2 && v[0] == '"' && v[n - 1] == '"') {
		v[n - 1] = 0;
		return v + 1;
	}
	return v;
}

static void add_endpoint(struct config *cfg, const char *v)
{
	if (cfg->endpoint_count < 8)
		cfg->endpoints[cfg->endpoint_count++] = strdup(v);
}

static int load_config(const char *path, struct config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->interval_ms = 30000;
	cfg->aggregate = false;
	cfg->aggregate_samples = 10;
	cfg->report_events = true;
	cfg->event_interval_ms = 0;
	cfg->report_logs = true;
	FILE *f = fopen(path, "r");
	if (!f) return -1;
	char line[2048];
	int in_array = 0;
	while (fgets(line, sizeof(line), f)) {
		strip_comment(line);
		char *s = trim(line);
		if (!*s) continue;
		char *v = NULL;
		if (in_array) {
			v = s;
		} else {
			char *eq = strchr(s, '=');
			if (!eq) continue;
			*eq++ = 0;
			char *k = trim(s);
			v = trim(eq);
			if (!strcmp(k, "endpoints") || !strcmp(k, "endpoint")) {
				if (*v == '[') {
					in_array = 1;
					v++;
				} else {
					add_endpoint(cfg, unquote(v));
					continue;
				}
			} else if (!strcmp(k, "cert")) { cfg->cert = strdup(unquote(v)); continue; }
			else if (!strcmp(k, "key")) { cfg->key = strdup(unquote(v)); continue; }
			else if (!strcmp(k, "ca")) { cfg->ca = strdup(unquote(v)); continue; }
			else if (!strcmp(k, "interval_ms")) { cfg->interval_ms = atoi(v); continue; }
			else if (!strcmp(k, "report_events")) { cfg->report_events = strcmp(unquote(v), "false") != 0; continue; }
			else if (!strcmp(k, "report_logs")) { cfg->report_logs = strcmp(unquote(v), "false") != 0; continue; }
			else continue;
		}
		if (in_array) {
			char *p = v;
			while (*p) {
				while (*p && (*p == ' ' || *p == '\t' || *p == ',')) p++;
				if (*p == ']') { in_array = 0; break; }
				if (!*p) break;
				if (*p == '"') {
					char *start = ++p;
					while (*p && *p != '"') p++;
					if (*p) *p++ = 0;
					add_endpoint(cfg, start);
				} else {
					char *start = p;
					while (*p && *p != ',' && *p != ']') p++;
					if (*p == ']') { *p = 0; add_endpoint(cfg, trim(start)); in_array = 0; break; }
					if (*p) *p++ = 0;
					add_endpoint(cfg, trim(start));
				}
			}
		}
	}
	fclose(f);
	return 0;
}

static int parse_prom_line(char *line, struct metric **metrics, int *nmetrics)
{
	char *brace = strchr(line, '{');
	char *end = strrchr(line, '}');
	if (!brace || !end || end < brace) return 0;
	*brace = 0;
	char *name = trim(line);
	char *value_s = trim(end + 1);
	char *endp = NULL;
	double value = strtod(value_s, &endp);
	if (endp == value_s) return 0;

	struct attr attrs[16];
	int nattrs = 0;
	char *p = brace + 1;
	while (p < end) {
		char *comma = strchr(p, ',');
		if (!comma || comma > end) comma = end;
		char save = *comma; *comma = 0;
		char *eq = strchr(p, '=');
		if (eq && nattrs < 16) {
			*eq = 0;
			char *k = trim(p);
			char *v = trim(eq + 1);
			if (v[0] == '"' && v[strlen(v) - 1] == '"') {
				v[strlen(v) - 1] = 0; v++;
			}
			attrs[nattrs].k = strdup(k);
			attrs[nattrs].v = strdup(v);
			nattrs++;
		}
		*comma = save;
		if (comma == end) break;
		p = comma + 1;
	}

	struct metric *m = NULL;
	for (int i = 0; i < *nmetrics; i++) {
		if (!strcmp((*metrics)[i].name, name)) { m = &(*metrics)[i]; break; }
	}
	if (!m) {
		if (*nmetrics >= 512) {
			for (int i = 0; i < nattrs; i++) { free(attrs[i].k); free(attrs[i].v); }
			return 0;
		}
		m = &(*metrics)[(*nmetrics)++];
		memset(m, 0, sizeof(*m));
		m->name = strdup(name);
	}
	if (m->npoints == m->cap) {
		int ncap = m->cap ? m->cap * 2 : 8;
		struct point *np = realloc(m->points, (size_t)ncap * sizeof(*np));
		if (!np) {
			for (int i = 0; i < nattrs; i++) { free(attrs[i].k); free(attrs[i].v); }
			return 0;
		}
		m->points = np;
		m->cap = ncap;
	}
	struct point *pt = &m->points[m->npoints++];
	pt->nattrs = nattrs;
	pt->value = value;
	pt->attrs = nattrs ? calloc((size_t)nattrs, sizeof(*pt->attrs)) : NULL;
	if (pt->attrs) {
		for (int i = 0; i < nattrs; i++) pt->attrs[i] = attrs[i];
	} else {
		for (int i = 0; i < nattrs; i++) { free(attrs[i].k); free(attrs[i].v); }
		pt->nattrs = 0;
	}
	return 1;
}

static void pb_reserve(struct pbuf *b, size_t extra)
{
	if (b->oom) return;
	if (b->len + extra <= b->cap) return;
	size_t ncap = b->cap ? b->cap * 2 : 256;
	while (ncap < b->len + extra) ncap *= 2;
	unsigned char *p = realloc(b->data, ncap);
	if (!p) { b->oom = 1; return; }
	b->data = p;
	b->cap = ncap;
}

static void pb_put_raw(struct pbuf *b, const void *data, size_t n)
{
	pb_reserve(b, n);
	if (b->oom) return;
	memcpy(b->data + b->len, data, n);
	b->len += n;
}

static void pb_put_varint(struct pbuf *b, uint64_t v)
{
	unsigned char tmp[10];
	size_t n = 0;
	do {
		tmp[n] = (unsigned char)(v & 0x7f);
		v >>= 7;
		if (v) tmp[n] |= 0x80;
		n++;
	} while (v);
	pb_put_raw(b, tmp, n);
}

static void pb_put_tag(struct pbuf *b, unsigned field, unsigned wire)
{
	pb_put_varint(b, ((uint64_t)field << 3) | wire);
}

static void pb_put_str(struct pbuf *b, unsigned field, const char *s)
{
	size_t n = strlen(s);
	pb_put_tag(b, field, 2);
	pb_put_varint(b, n);
	pb_put_raw(b, s, n);
}

static void pb_put_msg(struct pbuf *b, unsigned field, const struct pbuf *child)
{
	if (child->oom) { b->oom = 1; return; }
	pb_put_tag(b, field, 2);
	pb_put_varint(b, child->len);
	pb_put_raw(b, child->data, child->len);
}

static void pb_put_fixed64(struct pbuf *b, unsigned field, uint64_t v)
{
	unsigned char tmp[8];
	for (int i = 0; i < 8; i++) tmp[i] = (unsigned char)(v >> (8 * i));
	pb_put_tag(b, field, 1);
	pb_put_raw(b, tmp, 8);
}

static void pb_put_double(struct pbuf *b, unsigned field, double v)
{
	uint64_t bits;
	memcpy(&bits, &v, sizeof(bits));
	pb_put_fixed64(b, field, bits);
}

static void pb_put_kv(struct pbuf *b, unsigned field, const char *k, const char *v)
{
	struct pbuf av = {0};
	pb_put_str(&av, 1, v);
	struct pbuf kv = {0};
	pb_put_str(&kv, 1, k);
	pb_put_msg(&kv, 2, &av);
	pb_put_msg(b, field, &kv);
	free(av.data);
	free(kv.data);
}

static void free_metrics(struct metric *metrics, int nmetrics)
{
	for (int i = 0; i < nmetrics; i++) {
		for (int j = 0; j < metrics[i].npoints; j++) {
			for (int k = 0; k < metrics[i].points[j].nattrs; k++) {
				free(metrics[i].points[j].attrs[k].k);
				free(metrics[i].points[j].attrs[k].v);
			}
			free(metrics[i].points[j].attrs);
		}
		free(metrics[i].points);
		free(metrics[i].name);
	}
	free(metrics);
}

static uint64_t realtime_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void build_resource(struct pbuf *resource)
{
	char hostname[128] = "unknown";
	gethostname(hostname, sizeof(hostname) - 1);
	hostname[sizeof(hostname) - 1] = 0;
	pb_put_kv(resource, 1, "service.name", "wavetail-telemetry");
	pb_put_kv(resource, 1, "host.name", hostname);
}

#define MAX_LOG_EVENTS 256
#define MAX_EVENT_ATTRS 32

struct log_attr {
	char *k;
	char *v;
};

struct log_event {
	uint64_t ts_ns;
	char event_id[192];
	char event[64];
	char ifname[64];
	struct log_attr attrs[MAX_EVENT_ATTRS];
	int nattrs;
};

static struct log_event g_events[MAX_LOG_EVENTS];
static int g_event_head;
static int g_event_count;
static char g_event_id_prefix[160];
static uint64_t g_event_seq;

/* ---- syslog forwarding (ubox logd ubus "log" object → OTLP logs) ----
 * The AP keeps syslog only in a RAM ring (logread is just a client of the
 * ubus "log" object: method "read"). With stream=true logd hands us a pipe
 * fd and streams blob-encoded entries: the whole existing ring first, then
 * new lines as they are logged — snapshot and follow in one request. We
 * already speak ubus, so tail it natively: no PATH pitfalls under procd,
 * no child process, and entries arrive with a numeric priority and ms
 * timestamp. The ring caps volume so a chatty log cannot starve the AP
 * (the same lesson as the EAPoL per-frame logging). */
#define MAX_SYSLOG_LINES 256
#define SYSLOG_LINE_MAX 256
struct syslog_line {
	uint64_t ts_ns;
	int severity;
	char text[SYSLOG_LINE_MAX];
};
static struct syslog_line g_syslog[MAX_SYSLOG_LINES];
static int g_syslog_head;
static int g_syslog_count;

static void syslog_append(uint64_t ts_ns, int severity, const char *text)
{
	if (g_syslog_count == MAX_SYSLOG_LINES) {
		g_syslog_head = (g_syslog_head + 1) % MAX_SYSLOG_LINES;
		g_syslog_count--;
	}
	struct syslog_line *l = &g_syslog[(g_syslog_head + g_syslog_count) % MAX_SYSLOG_LINES];
	l->ts_ns = ts_ns;
	l->severity = severity;
	snprintf(l->text, sizeof(l->text), "%s", text);
	g_syslog_count++;
}

/* syslog priority (facility<<3|sev) → OTLP severity number */
static int severity_from_priority(int prio)
{
	switch (prio & 0x7) {
	case 0: case 1: case 2: case 3:
		return 17; // ERROR (emerg..err)
	case 4:
		return 13; // WARN
	case 7:
		return 5;  // DEBUG
	default:
		return 9;  // INFO (notice, info)
	}
}

static const char *severity_name(int sev)
{
	switch (sev) {
	case 5: return "DEBUG";
	case 13: return "WARN";
	case 17: return "ERROR";
	default: return "INFO";
	}
}

/* logd entry fields (mirrors logread's blobmsg policy) */
enum {
	LOG_EV_MSG,
	LOG_EV_ID,
	LOG_EV_PRIO,
	LOG_EV_SOURCE,
	LOG_EV_TIME,
	LOG_EV_MAX,
};
static const struct blobmsg_policy log_ev_policy[LOG_EV_MAX] = {
	[LOG_EV_MSG] = { .name = "msg", .type = BLOBMSG_TYPE_STRING },
	[LOG_EV_ID] = { .name = "id", .type = BLOBMSG_TYPE_INT32 },
	[LOG_EV_PRIO] = { .name = "priority", .type = BLOBMSG_TYPE_INT32 },
	[LOG_EV_SOURCE] = { .name = "source", .type = BLOBMSG_TYPE_INT32 },
	[LOG_EV_TIME] = { .name = "time", .type = BLOBMSG_TYPE_INT64 },
};

static void handle_log_entry(struct blob_attr **tb)
{
	if (!tb[LOG_EV_MSG] || !tb[LOG_EV_TIME])
		return;
	/* logd timestamps are realtime ms; OTLP wants ns */
	uint64_t ts_ns = (uint64_t)blobmsg_get_u64(tb[LOG_EV_TIME]) * 1000000ull;
	int prio = tb[LOG_EV_PRIO] ? (int)blobmsg_get_u32(tb[LOG_EV_PRIO]) : 6;
	char text[SYSLOG_LINE_MAX];
	/* source 0 = kernel (logread prefixes "kernel: ") */
	if (tb[LOG_EV_SOURCE] && blobmsg_get_u32(tb[LOG_EV_SOURCE]) == 0)
		snprintf(text, sizeof(text), "kernel: %s", blobmsg_get_string(tb[LOG_EV_MSG]));
	else
		snprintf(text, sizeof(text), "%s", blobmsg_get_string(tb[LOG_EV_MSG]));
	syslog_append(ts_ns, severity_from_priority(prio), text);
}

/* --- stream reading (same pattern as logread's logread_fd_data_cb) --- */
static void log_stream_read(struct ustream *s, int bytes)
{
	(void)bytes;
	while (true) {
		int len = 0;
		struct blob_attr *a = (void *)ustream_get_read_buf(s, &len);
		if (len < (int)sizeof(*a))
			break;
		int cur_len = (int)(blob_len(a) + sizeof(*a));
		if (len < cur_len)
			break;
		/* NB: no root-type check — logd writes entries with
		 * blob_buf_init(&b, 0), so the root blob type is UNSPEC. */
		struct blob_attr *tb[LOG_EV_MAX];
		blobmsg_parse(log_ev_policy, LOG_EV_MAX, tb, blob_data(a), blob_len(a));
		handle_log_entry(tb);
		ustream_consume(s, cur_len);
	}
}

static void log_stream_state(struct ustream *s);

static struct ustream_fd g_log_stream;
static struct blob_buf g_log_req_buf;

/* logd went away (reboot of logd only happens with logd restarts): retry */
static void log_retry_timer_cb(struct uloop_timeout *t)
{
	(void)t;
	log_stream_state(NULL);
}

static struct uloop_timeout g_log_retry_timer = { .cb = log_retry_timer_cb };

static void log_stream_state(struct ustream *s)
{
	if (s && !s->eof)
		return; // normal state change, still connected
	ustream_free(&g_log_stream.stream);
	close(g_log_stream.fd.fd);
	memset(&g_log_stream, 0, sizeof(g_log_stream));
	g_log_retry_timer.cb = log_retry_timer_cb;
	uloop_timeout_set(&g_log_retry_timer, 5000);
}

static void log_fd_cb(struct ubus_request *req, int fd)
{
	(void)req;
	memset(&g_log_stream, 0, sizeof(g_log_stream));
	g_log_stream.stream.notify_read = log_stream_read;
	g_log_stream.stream.notify_state = log_stream_state;
	ustream_fd_init(&g_log_stream, fd);
}

static struct ubus_request g_log_request;

static void log_stream_connect(struct ubus_context *ctx)
{
	uint32_t id;
	if (ubus_lookup_id(ctx, "log", &id) != 0) {
		fprintf(stderr, "no ubus log object; log forwarding disabled\n");
		return;
	}
	blob_buf_init(&g_log_req_buf, 0);
	/* lines=0 → logd sends its whole ring first, then follows */
	blobmsg_add_u8(&g_log_req_buf, "stream", 1);
	blobmsg_add_u8(&g_log_req_buf, "oneshot", 0);
	memset(&g_log_request, 0, sizeof(g_log_request));
	ubus_invoke_async(ctx, id, "read", g_log_req_buf.head, &g_log_request);
	g_log_request.fd_cb = log_fd_cb;
	ubus_complete_request_async(ctx, &g_log_request);
}

/* Tail procd's (ubox logd's) syslog ring over ubus. */
static void log_forwarder_init(struct ubus_context *ctx)
{
	if (!ctx) {
		fprintf(stderr, "no ubus; log forwarding disabled\n");
		return;
	}
	log_stream_connect(ctx);
}

struct pending_batch {
	char *data;
	size_t len;
};

struct endpoint_state {
	struct pending_batch batches[8];
	int head;
	int count;
	BIO *bio; /* persistent mTLS connection, rebuilt on failure */
};

static struct endpoint_state g_endpoint_state[8];

static struct ubus_context *g_ubus;
static struct ubus_subscriber g_subscriber;
static struct config g_cfg;

struct iface_entry {
	uint32_t id;
	char name[64];
};

static struct iface_entry g_ifaces[32];
static int g_iface_count;

static void event_free(struct log_event *ev)
{
	for (int i = 0; i < ev->nattrs; i++) {
		free(ev->attrs[i].k);
		free(ev->attrs[i].v);
	}
	memset(ev, 0, sizeof(*ev));
}

static void event_add_attr(struct log_event *ev, const char *k, const char *v)
{
	if (!k || !*k || ev->nattrs >= MAX_EVENT_ATTRS)
		return;
	ev->attrs[ev->nattrs].k = strdup(k);
	ev->attrs[ev->nattrs].v = strdup(v ? v : "");
	if (ev->attrs[ev->nattrs].k && ev->attrs[ev->nattrs].v)
		ev->nattrs++;
	else {
		free(ev->attrs[ev->nattrs].k);
		free(ev->attrs[ev->nattrs].v);
	}
}

static void queue_event(const char *ifname, const char *event, struct blob_attr *msg)
{
	if (g_event_count == MAX_LOG_EVENTS) {
		event_free(&g_events[g_event_head]);
		g_event_head = (g_event_head + 1) % MAX_LOG_EVENTS;
		g_event_count--;
	}
	int idx = (g_event_head + g_event_count) % MAX_LOG_EVENTS;
	struct log_event *ev = &g_events[idx];
	memset(ev, 0, sizeof(*ev));
	ev->ts_ns = realtime_ns();
	snprintf(ev->event_id, sizeof(ev->event_id), "%s-%llu", g_event_id_prefix,
		 (unsigned long long)++g_event_seq);
	snprintf(ev->event, sizeof(ev->event), "%s", event ? event : "unknown");
	snprintf(ev->ifname, sizeof(ev->ifname), "%s", ifname ? ifname : "unknown");

	if (msg) {
		struct blob_attr *attr;
		int rem;
		blobmsg_for_each_attr(attr, msg, rem) {
			const char *name = blobmsg_name(attr);
			char buf[64];
			const char *val = NULL;
			switch (blobmsg_type(attr)) {
			case BLOBMSG_TYPE_STRING:
				val = blobmsg_get_string(attr);
				break;
			case BLOBMSG_TYPE_INT8:
			case BLOBMSG_TYPE_INT16:
			case BLOBMSG_TYPE_INT32:
			case BLOBMSG_TYPE_INT64:
				snprintf(buf, sizeof(buf), "%lld", (long long)blobmsg_cast_s64(attr));
				val = buf;
				break;
			case BLOBMSG_TYPE_DOUBLE:
				snprintf(buf, sizeof(buf), "%.17g", blobmsg_get_double(attr));
				val = buf;
				break;
			default:
				break;
			}
			if (val)
				event_add_attr(ev, name, val);
		}
	}
	g_event_count++;
}

static const char *find_ifname_for_obj(uint32_t obj_id)
{
	for (int i = 0; i < g_iface_count; i++) {
		if (g_ifaces[i].id == obj_id)
			return g_ifaces[i].name;
	}
	return NULL;
}

static const char *msg_get_string(struct blob_attr *msg, const char *key)
{
	if (!msg)
		return NULL;
	struct blob_attr *attr;
	int rem;
	blobmsg_for_each_attr(attr, msg, rem) {
		if (!strcmp(blobmsg_name(attr), key) && blobmsg_type(attr) == BLOBMSG_TYPE_STRING)
			return blobmsg_get_string(attr);
	}
	return NULL;
}

static int ubus_notify_cb(struct ubus_context *ctx, struct ubus_object *obj,
			  struct ubus_request_data *req, const char *method,
			  struct blob_attr *msg)
{
	(void)ctx;
	(void)obj;
	const char *ifname = find_ifname_for_obj(req ? req->object : 0);
	if (!ifname)
		ifname = msg_get_string(msg, "ifname");
	if (!ifname)
		ifname = "unknown";
	queue_event(ifname, method, msg);
	return 0;
}

static bool ubus_new_obj_cb(struct ubus_context *ctx, struct ubus_subscriber *sub,
			    const char *path)
{
	(void)ctx;
	(void)sub;
	return strncmp(path, "hostapd.", 8) == 0 && path[8] != '\0';
}

struct iface_list {
	struct iface_entry items[32];
	int count;
};

static void lookup_hostapd_cb(struct ubus_context *ctx, struct ubus_object_data *obj,
			      void *priv)
{
	(void)ctx;
	struct iface_list *list = priv;
	if (!obj || !obj->path || strncmp(obj->path, "hostapd.", 8) != 0)
		return;
	const char *name = obj->path + 8;
	if (!*name || list->count >= 32)
		return;
	list->items[list->count].id = obj->id;
	snprintf(list->items[list->count].name, sizeof(list->items[list->count].name), "%s", name);
	list->count++;
}

static void emit_ubus_metric(FILE *stream, const char *metric, const char *dev,
			     const char *sta, double value)
{
	if (sta)
		fprintf(stream, "%s{device=\"%s\",station=\"%s\"} %.17g\n",
			metric, dev, sta, value);
	else
		fprintf(stream, "%s{device=\"%s\"} %.17g\n", metric, dev, value);
}

struct ubus_metric_ctx {
	FILE *stream;
	const char *dev;
};

static void status_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	(void)type;
	struct ubus_metric_ctx *mctx = req->priv;
	if (!mctx || !msg)
		return;
	enum {
		ST_STATUS, ST_BSSID, ST_SSID, ST_FREQ, ST_CHANNEL, ST_OP_CLASS,
		ST_BEACON_INT, ST_BSS_COLOR, ST_PHY, ST_RRM, ST_WNM, ST_AIRTIME,
		ST_DFS, __ST_MAX
	};
	static const struct blobmsg_policy policy[__ST_MAX] = {
		[ST_STATUS] = { .name = "status", .type = BLOBMSG_TYPE_STRING },
		[ST_BSSID] = { .name = "bssid", .type = BLOBMSG_TYPE_STRING },
		[ST_SSID] = { .name = "ssid", .type = BLOBMSG_TYPE_STRING },
		[ST_FREQ] = { .name = "freq", .type = BLOBMSG_TYPE_INT32 },
		[ST_CHANNEL] = { .name = "channel", .type = BLOBMSG_TYPE_INT32 },
		[ST_OP_CLASS] = { .name = "op_class", .type = BLOBMSG_TYPE_INT32 },
		[ST_BEACON_INT] = { .name = "beacon_interval", .type = BLOBMSG_TYPE_INT32 },
		[ST_BSS_COLOR] = { .name = "bss_color", .type = BLOBMSG_TYPE_INT32 },
		[ST_PHY] = { .name = "phy", .type = BLOBMSG_TYPE_STRING },
		[ST_RRM] = { .name = "rrm", .type = BLOBMSG_TYPE_TABLE },
		[ST_WNM] = { .name = "wnm", .type = BLOBMSG_TYPE_TABLE },
		[ST_AIRTIME] = { .name = "airtime", .type = BLOBMSG_TYPE_TABLE },
		[ST_DFS] = { .name = "dfs", .type = BLOBMSG_TYPE_TABLE },
	};
	struct blob_attr *tb[__ST_MAX] = {0};
	blobmsg_parse(policy, __ST_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));

	if (tb[ST_STATUS]) {
		const char *st = blobmsg_get_string(tb[ST_STATUS]);
		emit_ubus_metric(mctx->stream, "wlan_bss_enabled", mctx->dev, NULL,
				 !strcmp(st, "ENABLED") ? 1 : 0);
	}
	if (tb[ST_SSID]) {
		const char *ssid = blobmsg_get_string(tb[ST_SSID]);
		char escaped[128];
		size_t o = 0;
		for (const unsigned char *p = (const unsigned char *)ssid; *p && o + 2 < sizeof(escaped); p++) {
			if (*p == '"' || *p == '\\') { escaped[o++] = '\\'; escaped[o++] = (char)*p; }
			else if (*p == '\n' || *p == '\r') { escaped[o++] = ' '; }
			else escaped[o++] = (char)*p;
		}
		escaped[o] = 0;
		fprintf(mctx->stream, "wlan_bss_ssid_info{device=\"%s\",ssid=\"%s\"} 1\n",
			mctx->dev, escaped);
	}
	if (tb[ST_FREQ])
		emit_ubus_metric(mctx->stream, "wlan_bss_freq_mhz", mctx->dev, NULL,
				 (double)blobmsg_get_u32(tb[ST_FREQ]));
	if (tb[ST_CHANNEL])
		emit_ubus_metric(mctx->stream, "wlan_bss_channel", mctx->dev, NULL,
				 (double)blobmsg_get_u32(tb[ST_CHANNEL]));
	if (tb[ST_OP_CLASS])
		emit_ubus_metric(mctx->stream, "wlan_bss_op_class", mctx->dev, NULL,
				 (double)blobmsg_get_u32(tb[ST_OP_CLASS]));
	if (tb[ST_BEACON_INT])
		emit_ubus_metric(mctx->stream, "wlan_bss_beacon_interval", mctx->dev, NULL,
				 (double)blobmsg_get_u32(tb[ST_BEACON_INT]));
	if (tb[ST_BSS_COLOR])
		emit_ubus_metric(mctx->stream, "wlan_bss_color", mctx->dev, NULL,
				 (double)blobmsg_get_u32(tb[ST_BSS_COLOR]));

	if (tb[ST_RRM]) {
		enum { RRM_NR_TX, __RRM_MAX };
		static const struct blobmsg_policy p[__RRM_MAX] = {
			[RRM_NR_TX] = { .name = "neighbor_report_tx", .type = BLOBMSG_TYPE_INT64 },
		};
		struct blob_attr *r[__RRM_MAX] = {0};
		blobmsg_parse(p, __RRM_MAX, r, blobmsg_data(tb[ST_RRM]), blobmsg_len(tb[ST_RRM]));
		if (r[RRM_NR_TX])
			emit_ubus_metric(mctx->stream, "wlan_bss_rrm_neighbor_report_tx", mctx->dev, NULL,
					 (double)blobmsg_get_u64(r[RRM_NR_TX]));
	}
	if (tb[ST_WNM]) {
		enum { WNM_Q_RX, WNM_R_TX, WNM_R_RX, __WNM_MAX };
		static const struct blobmsg_policy p[__WNM_MAX] = {
			[WNM_Q_RX] = { .name = "bss_transition_query_rx", .type = BLOBMSG_TYPE_INT64 },
			[WNM_R_TX] = { .name = "bss_transition_request_tx", .type = BLOBMSG_TYPE_INT64 },
			[WNM_R_RX] = { .name = "bss_transition_response_rx", .type = BLOBMSG_TYPE_INT64 },
		};
		struct blob_attr *w[__WNM_MAX] = {0};
		blobmsg_parse(p, __WNM_MAX, w, blobmsg_data(tb[ST_WNM]), blobmsg_len(tb[ST_WNM]));
		if (w[WNM_Q_RX])
			emit_ubus_metric(mctx->stream, "wlan_bss_wnm_bss_transition_query_rx", mctx->dev, NULL,
					 (double)blobmsg_get_u64(w[WNM_Q_RX]));
		if (w[WNM_R_TX])
			emit_ubus_metric(mctx->stream, "wlan_bss_wnm_bss_transition_request_tx", mctx->dev, NULL,
					 (double)blobmsg_get_u64(w[WNM_R_TX]));
		if (w[WNM_R_RX])
			emit_ubus_metric(mctx->stream, "wlan_bss_wnm_bss_transition_response_rx", mctx->dev, NULL,
					 (double)blobmsg_get_u64(w[WNM_R_RX]));
	}
	if (tb[ST_AIRTIME]) {
		enum { AT_TIME, AT_BUSY, AT_UTIL, __AT_MAX };
		static const struct blobmsg_policy p[__AT_MAX] = {
			[AT_TIME] = { .name = "time", .type = BLOBMSG_TYPE_INT64 },
			[AT_BUSY] = { .name = "time_busy", .type = BLOBMSG_TYPE_INT64 },
			[AT_UTIL] = { .name = "utilization", .type = BLOBMSG_TYPE_INT16 },
		};
		struct blob_attr *a[__AT_MAX] = {0};
		blobmsg_parse(p, __AT_MAX, a, blobmsg_data(tb[ST_AIRTIME]), blobmsg_len(tb[ST_AIRTIME]));
		if (a[AT_TIME])
			emit_ubus_metric(mctx->stream, "wlan_bss_airtime_time_ms", mctx->dev, NULL,
					 (double)blobmsg_get_u64(a[AT_TIME]));
		if (a[AT_BUSY])
			emit_ubus_metric(mctx->stream, "wlan_bss_airtime_busy_ms", mctx->dev, NULL,
					 (double)blobmsg_get_u64(a[AT_BUSY]));
		if (a[AT_UTIL]) {
			/* hostapd channel_utilization is normalized 0..255
			 * (iface->channel_utilization = busy * 255 / total);
			 * expose a real 0..100 percentage. */
			double util = (double)blobmsg_get_u16(a[AT_UTIL]) * 100.0 / 255.0;
			if (util < 0.0) util = 0.0;
			if (util > 100.0) util = 100.0;
			emit_ubus_metric(mctx->stream, "wlan_bss_airtime_utilization", mctx->dev, NULL, util);
		}
	}
	if (tb[ST_DFS]) {
		enum { DFS_CAC, DFS_ACTIVE, DFS_LEFT, __DFS_MAX };
		static const struct blobmsg_policy p[__DFS_MAX] = {
			[DFS_CAC] = { .name = "cac_seconds", .type = BLOBMSG_TYPE_INT32 },
			[DFS_ACTIVE] = { .name = "cac_active", .type = BLOBMSG_TYPE_INT8 },
			[DFS_LEFT] = { .name = "cac_seconds_left", .type = BLOBMSG_TYPE_INT32 },
		};
		struct blob_attr *d[__DFS_MAX] = {0};
		blobmsg_parse(p, __DFS_MAX, d, blobmsg_data(tb[ST_DFS]), blobmsg_len(tb[ST_DFS]));
		if (d[DFS_CAC])
			emit_ubus_metric(mctx->stream, "wlan_bss_dfs_cac_seconds", mctx->dev, NULL,
					 (double)blobmsg_get_u32(d[DFS_CAC]));
		if (d[DFS_ACTIVE])
			emit_ubus_metric(mctx->stream, "wlan_bss_dfs_cac_active", mctx->dev, NULL,
					 (double)blobmsg_get_u8(d[DFS_ACTIVE]));
		if (d[DFS_LEFT])
			emit_ubus_metric(mctx->stream, "wlan_bss_dfs_cac_seconds_left", mctx->dev, NULL,
					 (double)blobmsg_get_u32(d[DFS_LEFT]));
	}
}

static void emit_nested_pair(FILE *stream, const char *rx_metric, const char *tx_metric,
			     const char *dev, const char *sta, struct blob_attr *table)
{
	if (!table)
		return;
	enum { PAIR_RX, PAIR_TX, __PAIR_MAX };
	static const struct blobmsg_policy p[__PAIR_MAX] = {
		[PAIR_RX] = { .name = "rx", .type = BLOBMSG_TYPE_INT64 },
		[PAIR_TX] = { .name = "tx", .type = BLOBMSG_TYPE_INT64 },
	};
	struct blob_attr *v[__PAIR_MAX] = {0};
	blobmsg_parse(p, __PAIR_MAX, v, blobmsg_data(table), blobmsg_len(table));
	if (v[PAIR_RX])
		fprintf(stream, "%s{device=\"%s\",station=\"%s\"} %llu\n", rx_metric, dev, sta,
			(unsigned long long)blobmsg_get_u64(v[PAIR_RX]));
	if (v[PAIR_TX])
		fprintf(stream, "%s{device=\"%s\",station=\"%s\"} %llu\n", tx_metric, dev, sta,
			(unsigned long long)blobmsg_get_u64(v[PAIR_TX]));
}

static void emit_nested_packets(FILE *stream, const char *dev, const char *sta,
				struct blob_attr *table)
{
	if (!table)
		return;
	enum { PKT_RX, PKT_TX, __PKT_MAX };
	static const struct blobmsg_policy p[__PKT_MAX] = {
		[PKT_RX] = { .name = "rx", .type = BLOBMSG_TYPE_INT32 },
		[PKT_TX] = { .name = "tx", .type = BLOBMSG_TYPE_INT32 },
	};
	struct blob_attr *v[__PKT_MAX] = {0};
	blobmsg_parse(p, __PKT_MAX, v, blobmsg_data(table), blobmsg_len(table));
	if (v[PKT_RX])
		fprintf(stream, "wlan_station_hostapd_rx_packets{device=\"%s\",station=\"%s\"} %u\n",
			dev, sta, blobmsg_get_u32(v[PKT_RX]));
	if (v[PKT_TX])
		fprintf(stream, "wlan_station_hostapd_tx_packets{device=\"%s\",station=\"%s\"} %u\n",
			dev, sta, blobmsg_get_u32(v[PKT_TX]));
}

static void emit_capability_array(FILE *stream, const char *metric, const char *dev,
				  const char *sta, struct blob_attr *array)
{
	if (!array || blobmsg_type(array) != BLOBMSG_TYPE_ARRAY)
		return;
	struct blob_attr *elem;
	int rem, index = 0;
	blobmsg_for_each_attr(elem, array, rem) {
		fprintf(stream, "%s{device=\"%s\",station=\"%s\",index=\"%d\"} %lld\n",
			metric, dev, sta, index, (long long)blobmsg_cast_s64(elem));
		index++;
	}
}

static void clients_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	(void)type;
	struct ubus_metric_ctx *mctx = req->priv;
	if (!mctx || !msg)
		return;
	enum { CL_FREQ, CL_CLIENTS, __CL_MAX };
	static const struct blobmsg_policy top[__CL_MAX] = {
		[CL_FREQ] = { .name = "freq", .type = BLOBMSG_TYPE_INT32 },
		[CL_CLIENTS] = { .name = "clients", .type = BLOBMSG_TYPE_TABLE },
	};
	struct blob_attr *tb[__CL_MAX] = {0};
	blobmsg_parse(top, __CL_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
	if (!tb[CL_CLIENTS])
		return;

	enum {
		C_AUTH, C_ASSOC, C_AUTHORIZED, C_PREAUTH, C_WDS, C_WMM, C_HT, C_VHT,
		C_HE, C_WPS, C_MFP, C_MBO, C_AID, C_BYTES, C_AIRTIME, C_PACKETS,
		C_RATE, C_SIGNAL, C_RRM, C_EXTCAP, __C_MAX
	};
	static const struct blobmsg_policy cp[__C_MAX] = {
		[C_AUTH] = { .name = "auth", .type = BLOBMSG_TYPE_INT8 },
		[C_ASSOC] = { .name = "assoc", .type = BLOBMSG_TYPE_INT8 },
		[C_AUTHORIZED] = { .name = "authorized", .type = BLOBMSG_TYPE_INT8 },
		[C_PREAUTH] = { .name = "preauth", .type = BLOBMSG_TYPE_INT8 },
		[C_WDS] = { .name = "wds", .type = BLOBMSG_TYPE_INT8 },
		[C_WMM] = { .name = "wmm", .type = BLOBMSG_TYPE_INT8 },
		[C_HT] = { .name = "ht", .type = BLOBMSG_TYPE_INT8 },
		[C_VHT] = { .name = "vht", .type = BLOBMSG_TYPE_INT8 },
		[C_HE] = { .name = "he", .type = BLOBMSG_TYPE_INT8 },
		[C_WPS] = { .name = "wps", .type = BLOBMSG_TYPE_INT8 },
		[C_MFP] = { .name = "mfp", .type = BLOBMSG_TYPE_INT8 },
		[C_MBO] = { .name = "mbo", .type = BLOBMSG_TYPE_INT8 },
		[C_AID] = { .name = "aid", .type = BLOBMSG_TYPE_INT32 },
		[C_BYTES] = { .name = "bytes", .type = BLOBMSG_TYPE_TABLE },
		[C_AIRTIME] = { .name = "airtime", .type = BLOBMSG_TYPE_TABLE },
		[C_PACKETS] = { .name = "packets", .type = BLOBMSG_TYPE_TABLE },
		[C_RATE] = { .name = "rate", .type = BLOBMSG_TYPE_TABLE },
		[C_SIGNAL] = { .name = "signal", .type = BLOBMSG_TYPE_INT32 },
		[C_RRM] = { .name = "rrm", .type = BLOBMSG_TYPE_ARRAY },
		[C_EXTCAP] = { .name = "extended_capabilities", .type = BLOBMSG_TYPE_ARRAY },
	};

	struct blob_attr *cattr;
	int rem;
	blobmsg_for_each_attr(cattr, tb[CL_CLIENTS], rem) {
		if (blobmsg_type(cattr) != BLOBMSG_TYPE_TABLE)
			continue;
		const char *sta = blobmsg_name(cattr);
		if (!sta || !*sta)
			continue;
		struct blob_attr *c[__C_MAX] = {0};
		blobmsg_parse(cp, __C_MAX, c, blobmsg_data(cattr), blobmsg_len(cattr));
		const char *dev = mctx->dev;
		FILE *stream = mctx->stream;
		emit_ubus_metric(stream, "wlan_station_hostapd_auth", dev, sta, c[C_AUTH] ? blobmsg_get_u8(c[C_AUTH]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_assoc", dev, sta, c[C_ASSOC] ? blobmsg_get_u8(c[C_ASSOC]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_authorized", dev, sta, c[C_AUTHORIZED] ? blobmsg_get_u8(c[C_AUTHORIZED]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_preauth", dev, sta, c[C_PREAUTH] ? blobmsg_get_u8(c[C_PREAUTH]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_wds", dev, sta, c[C_WDS] ? blobmsg_get_u8(c[C_WDS]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_wmm", dev, sta, c[C_WMM] ? blobmsg_get_u8(c[C_WMM]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_ht", dev, sta, c[C_HT] ? blobmsg_get_u8(c[C_HT]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_vht", dev, sta, c[C_VHT] ? blobmsg_get_u8(c[C_VHT]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_he", dev, sta, c[C_HE] ? blobmsg_get_u8(c[C_HE]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_wps", dev, sta, c[C_WPS] ? blobmsg_get_u8(c[C_WPS]) : 0);
		emit_ubus_metric(stream, "wlan_station_hostapd_mfp", dev, sta, c[C_MFP] ? blobmsg_get_u8(c[C_MFP]) : 0);
		if (c[C_MBO])
			emit_ubus_metric(stream, "wlan_station_hostapd_mbo", dev, sta, blobmsg_get_u8(c[C_MBO]));
		if (c[C_AID])
			emit_ubus_metric(stream, "wlan_station_hostapd_aid", dev, sta, blobmsg_get_u32(c[C_AID]));
		if (c[C_SIGNAL])
			emit_ubus_metric(stream, "wlan_station_hostapd_signal_dbm", dev, sta,
					 (double)(int32_t)blobmsg_get_u32(c[C_SIGNAL]));
		emit_nested_pair(stream, "wlan_station_hostapd_rx_bytes", "wlan_station_hostapd_tx_bytes",
				 dev, sta, c[C_BYTES]);
		emit_nested_pair(stream, "wlan_station_hostapd_rx_airtime_ms", "wlan_station_hostapd_tx_airtime_ms",
				 dev, sta, c[C_AIRTIME]);
		emit_nested_packets(stream, dev, sta, c[C_PACKETS]);
		emit_capability_array(stream, "wlan_station_hostapd_rrm_capability", dev, sta, c[C_RRM]);
		emit_capability_array(stream, "wlan_station_hostapd_ext_capability", dev, sta, c[C_EXTCAP]);
	}
}

static void collect_ubus_metrics(struct ubus_context *ctx, FILE *stream)
{
	if (!ctx)
		return;
	struct iface_list list = {0};
	if (ubus_lookup(ctx, NULL, lookup_hostapd_cb, &list) < 0)
		return;
	g_iface_count = list.count;
	for (int i = 0; i < list.count; i++)
		g_ifaces[i] = list.items[i];

	for (int i = 0; i < list.count; i++) {
		struct ubus_metric_ctx mctx = { .stream = stream, .dev = list.items[i].name };
		ubus_invoke(ctx, list.items[i].id, "get_status", NULL, status_cb, &mctx, 500);
		ubus_invoke(ctx, list.items[i].id, "get_clients", NULL, clients_cb, &mctx, 500);
	}
}


#define MAX_AGG_ATTRS 8
#define MAX_AGG_ENTRIES 4096

struct agg_entry {
	char *name;
	struct attr attrs[MAX_AGG_ATTRS];
	int nattrs;
	double min;
	double max;
	double sum;
	double last;
	int count;
	bool is_counter;
};

static struct agg_entry *g_agg;
static int g_agg_count;
static int g_agg_cap;
static int g_agg_samples;

static bool metric_is_counter(const char *name)
{
	static const char *const needles[] = {
		"_bytes", "_packets", "_retries", "_failed", "_duration",
		"_msdu", "_beacons", "_mpdus", "_fcs_error", "_time",
		"_msdu_retries", "_msdu_failed", "_neighbor_report_tx",
		"_query_rx", "_request_tx", "_response_rx", "_cac_seconds",
	};
	for (size_t i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
		if (strstr(name, needles[i]))
			return true;
	}
	return false;
}

static void agg_clear(void)
{
	for (int i = 0; i < g_agg_count; i++) {
		free(g_agg[i].name);
		for (int j = 0; j < g_agg[i].nattrs; j++) {
			free(g_agg[i].attrs[j].k);
			free(g_agg[i].attrs[j].v);
		}
	}
	g_agg_count = 0;
}

static struct agg_entry *agg_find_or_add(const char *name, struct point *pt)
{
	for (int i = 0; i < g_agg_count; i++) {
		struct agg_entry *e = &g_agg[i];
		if (strcmp(e->name, name) || e->nattrs != pt->nattrs)
			continue;
		bool same = true;
		for (int j = 0; j < e->nattrs; j++) {
			if (strcmp(e->attrs[j].k, pt->attrs[j].k) ||
			    strcmp(e->attrs[j].v, pt->attrs[j].v)) {
				same = false;
				break;
			}
		}
		if (same)
			return e;
	}
	if (g_agg_count >= MAX_AGG_ENTRIES)
		return NULL;
	if (g_agg_count == g_agg_cap) {
		int ncap = g_agg_cap ? g_agg_cap * 2 : 256;
		struct agg_entry *np = realloc(g_agg, (size_t)ncap * sizeof(*np));
		if (!np)
			return NULL;
		g_agg = np;
		g_agg_cap = ncap;
	}
	struct agg_entry *e = &g_agg[g_agg_count++];
	memset(e, 0, sizeof(*e));
	e->name = strdup(name);
	e->nattrs = pt->nattrs > MAX_AGG_ATTRS ? MAX_AGG_ATTRS : pt->nattrs;
	for (int j = 0; j < e->nattrs; j++) {
		e->attrs[j].k = strdup(pt->attrs[j].k);
		e->attrs[j].v = strdup(pt->attrs[j].v);
	}
	e->is_counter = metric_is_counter(name);
	e->min = e->max = e->sum = e->last = pt->value;
	e->count = 1;
	return e;
}

static void agg_add_point(const char *name, struct point *pt)
{
	bool existed = false;
	for (int i = 0; i < g_agg_count; i++) {
		struct agg_entry *e = &g_agg[i];
		if (strcmp(e->name, name) || e->nattrs != pt->nattrs)
			continue;
		bool same = true;
		for (int j = 0; j < e->nattrs; j++) {
			if (strcmp(e->attrs[j].k, pt->attrs[j].k) ||
			    strcmp(e->attrs[j].v, pt->attrs[j].v)) {
				same = false;
				break;
			}
		}
		if (same) {
			if (pt->value < e->min) e->min = pt->value;
			if (pt->value > e->max) e->max = pt->value;
			e->sum += pt->value;
			e->last = pt->value;
			e->count++;
			existed = true;
			break;
		}
	}
	if (!existed)
		(void)agg_find_or_add(name, pt);
}

static char *agg_encode_otlp(size_t *out_len)
{
	struct pbuf scope_metrics = {0};
	for (int i = 0; i < g_agg_count; i++) {
		struct agg_entry *e = &g_agg[i];
		double value = e->is_counter ? e->last : (e->sum / (double)e->count);
		struct pbuf gauge = {0};
		struct pbuf dp = {0};
		for (int j = 0; j < e->nattrs; j++)
			pb_put_kv(&dp, 7, e->attrs[j].k, e->attrs[j].v);
		pb_put_fixed64(&dp, 3, realtime_ns());
		pb_put_double(&dp, 4, value);
		pb_put_msg(&gauge, 1, &dp);
		free(dp.data);
		struct pbuf metric_msg = {0};
		pb_put_str(&metric_msg, 1, e->name);
		pb_put_msg(&metric_msg, 5, &gauge);
		pb_put_msg(&scope_metrics, 2, &metric_msg);
		free(gauge.data);
		free(metric_msg.data);
	}
	agg_clear();
	struct pbuf resource = {0};
	build_resource(&resource);
	struct pbuf resource_metrics = {0};
	pb_put_msg(&resource_metrics, 1, &resource);
	pb_put_msg(&resource_metrics, 2, &scope_metrics);
	struct pbuf request = {0};
	pb_put_msg(&request, 1, &resource_metrics);
	free(scope_metrics.data);
	free(resource_metrics.data);
	free(resource.data);
	if (request.oom) { free(request.data); return NULL; }
	*out_len = request.len;
	return (char *)request.data;
}

static uint64_t g_last_event_flush_ms;

static uint64_t monotonic_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static bool events_due(void)
{
	if (g_event_count == 0)
		return false;
	if (g_cfg.event_interval_ms <= 0)
		return true;
	return monotonic_ms() - g_last_event_flush_ms >= (uint64_t)g_cfg.event_interval_ms;
}

static char *collect_otlp(struct ubus_context *ctx, size_t *out_len)
{
	char *prom = NULL;
	size_t plen = 0;
	FILE *mem = open_memstream(&prom, &plen);
	if (!mem) return NULL;
	show_metrics(mem);
	collect_ubus_metrics(ctx, mem);
	fclose(mem);
	if (!prom) return NULL;

	struct metric *metrics = calloc(512, sizeof(*metrics));
	if (!metrics) { free(prom); return NULL; }
	int nmetrics = 0;
	char *save = NULL;
	for (char *line = strtok_r(prom, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
		parse_prom_line(line, &metrics, &nmetrics);
	free(prom);

	if (g_cfg.aggregate) {
		for (int i = 0; i < nmetrics; i++) {
			for (int j = 0; j < metrics[i].npoints; j++)
				agg_add_point(metrics[i].name, &metrics[i].points[j]);
		}
		free_metrics(metrics, nmetrics);
		g_agg_samples++;
		int target = g_cfg.aggregate_samples > 0 ? g_cfg.aggregate_samples : 10;
		if (g_agg_samples < target && g_agg_count < MAX_AGG_ENTRIES)
			return NULL;
		g_agg_samples = 0;
		return agg_encode_otlp(out_len);
	}

	uint64_t now_ns = realtime_ns();

	struct pbuf scope_metrics = {0};
	for (int i = 0; i < nmetrics; i++) {
		struct pbuf gauge = {0};
		for (int j = 0; j < metrics[i].npoints; j++) {
			struct point *pt = &metrics[i].points[j];
			struct pbuf dp = {0};
			for (int k = 0; k < pt->nattrs; k++)
				pb_put_kv(&dp, 7, pt->attrs[k].k, pt->attrs[k].v);
			pb_put_fixed64(&dp, 3, now_ns);
			pb_put_double(&dp, 4, pt->value);
			pb_put_msg(&gauge, 1, &dp);
			free(dp.data);
		}
		struct pbuf metric_msg = {0};
		pb_put_str(&metric_msg, 1, metrics[i].name);
		pb_put_msg(&metric_msg, 5, &gauge);
		pb_put_msg(&scope_metrics, 2, &metric_msg);
		free(gauge.data);
		free(metric_msg.data);
	}
	free_metrics(metrics, nmetrics);

	struct pbuf resource = {0};
	build_resource(&resource);
	struct pbuf resource_metrics = {0};
	pb_put_msg(&resource_metrics, 1, &resource);
	pb_put_msg(&resource_metrics, 2, &scope_metrics);
	struct pbuf request = {0};
	pb_put_msg(&request, 1, &resource_metrics);

	free(scope_metrics.data);
	free(resource_metrics.data);
	free(resource.data);
	if (request.oom) { free(request.data); return NULL; }
	*out_len = request.len;
	return (char *)request.data;
}

static void pb_put_varint_field(struct pbuf *b, unsigned field, uint64_t v)
{
	pb_put_tag(b, field, 0);
	pb_put_varint(b, v);
}

static char *collect_otlp_logs(size_t *out_len)
{
	if (g_event_count == 0)
		return NULL;
	struct pbuf scope_logs = {0};
	for (int i = 0; i < g_event_count; i++) {
		struct log_event *ev = &g_events[(g_event_head + i) % MAX_LOG_EVENTS];
		struct pbuf lr = {0};
		pb_put_fixed64(&lr, 1, ev->ts_ns);
		pb_put_varint_field(&lr, 2, 9);
		pb_put_str(&lr, 3, "INFO");
		struct pbuf body = {0};
		pb_put_str(&body, 1, ev->event);
		pb_put_msg(&lr, 5, &body);
		pb_put_kv(&lr, 6, "event_id", ev->event_id);
		pb_put_kv(&lr, 6, "event", ev->event);
		pb_put_kv(&lr, 6, "ifname", ev->ifname);
		for (int j = 0; j < ev->nattrs; j++)
			pb_put_kv(&lr, 6, ev->attrs[j].k, ev->attrs[j].v);
		pb_put_fixed64(&lr, 11, ev->ts_ns);
		pb_put_msg(&scope_logs, 2, &lr);
		free(body.data);
		free(lr.data);
	}
	struct pbuf resource = {0};
	build_resource(&resource);
	struct pbuf resource_logs = {0};
	pb_put_msg(&resource_logs, 1, &resource);
	pb_put_msg(&resource_logs, 2, &scope_logs);
	struct pbuf request = {0};
	pb_put_msg(&request, 1, &resource_logs);
	free(scope_logs.data);
	free(resource_logs.data);
	free(resource.data);

	if (request.oom) { free(request.data); return NULL; }
	*out_len = request.len;
	return (char *)request.data;
}

/* The OTLP receiver port and paths are fixed by the deployment; endpoints
 * are bare hosts (IPv4/IPv6 literal or DNS name) delivered in the config
 * (later: by the agent's desired state). No URL parsing: a previous
 * host:port split cut bracketed IPv6 literals at the first colon and TLS
 * verification then failed on host "[2a10". */
#define OTLP_PORT "4318"
#define OTLP_METRICS_PATH "/v1/metrics"
#define OTLP_LOGS_PATH "/v1/logs"
/* Server must answer within this window or the connection is rebuilt;
 * pushes are periodic, so a stalled peer must not wedge the uloop loop. */
#define OTLP_READ_TIMEOUT_S 30

static void endpoint_disconnect(struct endpoint_state *st)
{
	if (st->bio) {
		BIO_free_all(st->bio);
		st->bio = NULL;
	}
}

static void endpoint_close_all(void)
{
	for (int i = 0; i < g_cfg.endpoint_count; i++)
		endpoint_disconnect(&g_endpoint_state[i]);
}

static void set_read_timeout(BIO *bio)
{
	int fd = -1;
	if (BIO_get_fd(bio, &fd) < 0 || fd < 0)
		return;
	struct timeval tv = { .tv_sec = OTLP_READ_TIMEOUT_S };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/* Dial one endpoint and stash the connection in its state. Host may be an
 * IPv4/IPv6 literal (no brackets: there is no URL, so no bracket syntax) or
 * a DNS name; certificate verification matches whichever form is given. */
static int endpoint_connect(const char *host, struct endpoint_state *st)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	if (!ctx) {
		ERR_print_errors_fp(stderr);
		return -1;
	}
	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	if (!g_cfg.ca || SSL_CTX_load_verify_locations(ctx, g_cfg.ca, NULL) != 1 ||
	    !g_cfg.cert || SSL_CTX_use_certificate_chain_file(ctx, g_cfg.cert) != 1 ||
	    !g_cfg.key || SSL_CTX_use_PrivateKey_file(ctx, g_cfg.key, SSL_FILETYPE_PEM) != 1) {
		fprintf(stderr, "TLS setup for %s failed: ", host);
		ERR_print_errors_fp(stderr);
		SSL_CTX_free(ctx);
		return -1;
	}
	BIO *bio = BIO_new_ssl_connect(ctx);
	SSL_CTX_free(ctx); /* BIO holds its own reference */
	if (!bio) {
		ERR_print_errors_fp(stderr);
		return -1;
	}
	SSL *ssl = NULL;
	BIO_get_ssl(bio, &ssl);
	if (!ssl) {
		BIO_free_all(bio);
		return -1;
	}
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
	char hostport[300];
	/* Connect BIO parses "host:service" at the last colon; IPv6 literals
	 * must be bracketed (RFC 3986 §3.2.2 form) or the parser yields NULL
	 * host/service. */
	if (strchr(host, ':'))
		snprintf(hostport, sizeof(hostport), "[%s]:" OTLP_PORT, host);
	else
		snprintf(hostport, sizeof(hostport), "%s:" OTLP_PORT, host);
	BIO_set_conn_hostname(bio, hostport);
	if (BIO_do_connect(bio) <= 0 || BIO_do_handshake(bio) <= 0) {
		fprintf(stderr, "TLS connect to %s failed: ", host);
		ERR_print_errors_fp(stderr);
		BIO_free_all(bio);
		return -1;
	}
	set_read_timeout(bio);
	st->bio = bio;
	return 0;
}

/* Host header: IPv6 literals are bracketed per RFC 3986 §3.2.2 / RFC 9110
 * Appendix B; everything else is emitted as-is. */
static void host_header_value(const char *host, char *out, size_t outlen)
{
	if (strchr(host, ':'))
		snprintf(out, outlen, "[%s]", host);
	else
		snprintf(out, outlen, "%s", host);
}

/* One POST over the endpoint's persistent connection. On any transport
 * failure the connection is dropped; a single immediate redial-and-retry
 * absorbs peers that closed the idle connection between cycles. */
static int post_otlp(const char *host, size_t ep, const char *path,
	const char *body, size_t body_len)
{
	struct endpoint_state *st = &g_endpoint_state[ep];
	if (!st->bio && endpoint_connect(host, st) < 0)
		return -1;
	char hosthdr[320];
	host_header_value(host, hosthdr, sizeof(hosthdr));
	char hdr[1024];
	int hlen = snprintf(hdr, sizeof(hdr),
		"POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-protobuf\r\nContent-Length: %zu\r\n\r\n",
		path, hosthdr, body_len);
	char resp[512];
	for (int attempt = 0; attempt < 2; attempt++) {
		if (BIO_write(st->bio, hdr, hlen) == hlen &&
		    BIO_write(st->bio, body, (int)body_len) == (int)body_len) {
			int r = BIO_read(st->bio, resp, sizeof(resp) - 1);
			if (r > 0) {
				resp[r] = 0;
				if (strstr(resp, " 200 ") != NULL)
					return 0;
				/* Rejections (413, 503, ...) must be visible: the
				 * retry buffer would otherwise swallow them. */
				char *nl = strchr(resp, '\n');
				fprintf(stderr, "OTLP push to %s%s rejected: %.*s\n",
					host, path, nl ? (int)(nl - resp) : (int)sizeof(resp) - 1, resp);
				return -1;
			}
		}
		endpoint_disconnect(st);
		if (attempt == 1 || endpoint_connect(host, st) < 0)
			break;
	}
	return -1;
}

static void clear_events(void)
{
	for (int i = 0; i < g_event_count; i++)
		event_free(&g_events[(g_event_head + i) % MAX_LOG_EVENTS]);
	g_event_head = 0;
	g_event_count = 0;
}

static void enqueue_metrics(int ep, const char *data, size_t len)
{
	struct endpoint_state *st = &g_endpoint_state[ep];
	if (st->count == 8) {
		free(st->batches[st->head].data);
		st->batches[st->head].data = NULL;
		st->head = (st->head + 1) % 8;
		st->count--;
	}
	int idx = (st->head + st->count) % 8;
	st->batches[idx].data = malloc(len);
	if (!st->batches[idx].data)
		return;
	memcpy(st->batches[idx].data, data, len);
	st->batches[idx].len = len;
	st->count++;
}

static void flush_endpoint_metrics(int ep)
{
	struct endpoint_state *st = &g_endpoint_state[ep];
	while (st->count > 0) {
		struct pending_batch *b = &st->batches[st->head];
		if (post_otlp(g_cfg.endpoints[ep], (size_t)ep, OTLP_METRICS_PATH,
			    (const char *)b->data, b->len) < 0) {
			fprintf(stderr, "OTLP metrics push failed: %s (queued=%d)\n",
				g_cfg.endpoints[ep], st->count);
			return;
		}
		free(b->data);
		b->data = NULL;
		st->head = (st->head + 1) % 8;
		st->count--;
	}
}

/* Export the syslog ring as an OTLP ExportLogsServiceRequest, mirroring
 * collect_otlp_logs. Lines are one LogRecord each with severity number +
 * name from the syslog priority; the raw line (with source prefix) is the
 * body. Returns NULL when there is nothing to send. */
static char *collect_syslog_otlp(size_t *out_len)
{
	if (g_syslog_count == 0)
		return NULL;
	struct pbuf scope_logs = {0};
	for (int i = 0; i < g_syslog_count; i++) {
		struct syslog_line *l = &g_syslog[(g_syslog_head + i) % MAX_SYSLOG_LINES];
		struct pbuf lr = {0};
		pb_put_fixed64(&lr, 1, l->ts_ns);
		pb_put_varint_field(&lr, 2, l->severity);
		pb_put_str(&lr, 3, severity_name(l->severity));
		struct pbuf body = {0};
		pb_put_str(&body, 1, l->text);
		pb_put_msg(&lr, 5, &body);
		pb_put_kv(&lr, 6, "source", "syslog");
		pb_put_msg(&scope_logs, 2, &lr);
		free(body.data);
		free(lr.data);
	}
	struct pbuf resource = {0};
	build_resource(&resource);
	struct pbuf resource_logs = {0};
	pb_put_msg(&resource_logs, 1, &resource);
	pb_put_msg(&resource_logs, 2, &scope_logs);
	struct pbuf request = {0};
	pb_put_msg(&request, 1, &resource_logs);
	free(scope_logs.data);
	free(resource_logs.data);
	free(resource.data);

	if (request.oom) { free(request.data); return NULL; }
	*out_len = request.len;
	return (char *)request.data;
}

static void collect_and_push(void)
{
	size_t len = 0;
	char *body = collect_otlp(g_ubus, &len);
	if (body) {
		for (int i = 0; i < g_cfg.endpoint_count; i++) {
			enqueue_metrics(i, body, len);
			flush_endpoint_metrics(i);
		}
		free(body);
	}
	size_t llen = 0;
	char *logs = g_cfg.report_events ? collect_otlp_logs(&llen) : NULL;
	if (logs && !events_due()) { free(logs); logs = NULL; }
	if (logs) {
		g_last_event_flush_ms = monotonic_ms();
		int all_ok = 1;
		for (int i = 0; i < g_cfg.endpoint_count; i++) {
			if (post_otlp(g_cfg.endpoints[i], (size_t)i, OTLP_LOGS_PATH,
				    logs, llen) < 0) {
				fprintf(stderr, "OTLP logs push failed: %s\n",
					g_cfg.endpoints[i]);
				all_ok = 0;
			}
		}
		free(logs);
		if (all_ok)
			clear_events();
	}
	/* syslog ring: flush every cycle, drop only when every endpoint took it */
	if (g_cfg.report_logs) {
		size_t slen = 0;
		char *slogs = collect_syslog_otlp(&slen);
		if (slogs) {
			int all_ok = 1;
			for (int i = 0; i < g_cfg.endpoint_count; i++) {
				if (post_otlp(g_cfg.endpoints[i], (size_t)i, OTLP_LOGS_PATH,
					    slogs, slen) < 0) {
					fprintf(stderr, "OTLP syslog push failed: %s\n",
						g_cfg.endpoints[i]);
					all_ok = 0;
				}
			}
			free(slogs);
			if (all_ok) {
				g_syslog_head = 0;
				g_syslog_count = 0;
			}
		}
	}
}

static void collect_timer_cb(struct uloop_timeout *timer)
{
	collect_and_push();
	int interval = g_cfg.interval_ms > 0 ? g_cfg.interval_ms : 30000;
	uloop_timeout_set(timer, interval);
}

int main(int argc, char **argv)
{
	const char *config_path = (argc > 1) ? argv[1] : "/etc/wavetail/telemetry.conf";
	if (load_config(config_path, &g_cfg) < 0) {
		fprintf(stderr, "cannot read config %s\n", config_path);
		return 1;
	}

	char boot_id[80] = "boot";
	FILE *bf = fopen("/proc/sys/kernel/random/boot_id", "r");
	if (bf) {
		if (fgets(boot_id, sizeof(boot_id), bf)) {
			char *nl = strchr(boot_id, '\n');
			if (nl) *nl = 0;
		}
		fclose(bf);
	}
	char hostname[128] = "ap";
	gethostname(hostname, sizeof(hostname) - 1);
	hostname[sizeof(hostname) - 1] = 0;
	snprintf(g_event_id_prefix, sizeof(g_event_id_prefix), "%s-%s", hostname, boot_id);

	uloop_init();
	g_ubus = ubus_connect(NULL);
	if (g_ubus) {
		ubus_add_uloop(g_ubus);
		memset(&g_subscriber, 0, sizeof(g_subscriber));
		g_subscriber.cb = ubus_notify_cb;
		g_subscriber.new_obj_cb = ubus_new_obj_cb;
		g_subscriber.obj.name = "wavetail-telemetry";
		if (ubus_register_subscriber(g_ubus, &g_subscriber) < 0)
			fprintf(stderr, "failed to register ubus subscriber\n");
	} else {
		fprintf(stderr, "ubus unavailable; continuing with nl80211 only\n");
	}
	/* tail procd's syslog ring (snapshot + subscription) once ubus is up */
	log_forwarder_init(g_ubus);

	queue_event("system", "collector_started", NULL);
	static struct uloop_timeout timer;
	timer.cb = collect_timer_cb;
	uloop_timeout_set(&timer, 1000);
	uloop_run();
	endpoint_close_all();
	return 0;
}

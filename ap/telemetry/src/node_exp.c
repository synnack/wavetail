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

#include "nl80211.h"

#define ROOTPAGE  "<html><head><title>Metrics exporter</title></head><body><ul><li><a href=\"/metrics\">metrics</a></li></ul></body></html>"
#define NOT_FOUND_ERROR "<html><head><title>Document not found</title></head><body><h1>404 - Document not found</h1></body></html>"
#define UNUSED(x) (void)(x)

#define BIT(x) (1ULL<<(x))


struct client_context {
	FILE *stream;
	int nl80211_id;
	struct nl_sock *nls;
	int if_count;
	uint32_t if_index[16];
	uint32_t if_num_sta[16];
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
	uint8_t channel_width;
	if (rinfo[NL80211_RATE_INFO_160_MHZ_WIDTH]) {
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


/* wifictl-telemetry: single-process libnl collector -> OTLP/HTTP protobuf over mTLS.
 * No inbound HTTP, no fork-per-connection. Initial libnl-only implementation;
 * ubus/11k/event integration is added in the collector rewrite.
 */

struct config {
	char *endpoints[8];
	int endpoint_count;
	char *cert, *key, *ca;
	int interval_ms;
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

static int load_config(const char *path, struct config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->interval_ms = 30000;
	FILE *f = fopen(path, "r");
	if (!f) return -1;
	char line[1024];
	while (fgets(line, sizeof(line), f)) {
		char *s = trim(line);
		if (!*s || *s == '#') continue;
		char *eq = strchr(s, '=');
		if (!eq) continue;
		*eq++ = 0;
		char *k = trim(s), *v = trim(eq);
		if (!strcmp(k, "endpoint") && cfg->endpoint_count < 8)
			cfg->endpoints[cfg->endpoint_count++] = strdup(v);
		else if (!strcmp(k, "cert")) cfg->cert = strdup(v);
		else if (!strcmp(k, "key")) cfg->key = strdup(v);
		else if (!strcmp(k, "ca")) cfg->ca = strdup(v);
		else if (!strcmp(k, "interval_ms")) cfg->interval_ms = atoi(v);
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

static char *collect_otlp(size_t *out_len)
{
	char *prom = NULL;
	size_t plen = 0;
	FILE *mem = open_memstream(&prom, &plen);
	if (!mem) return NULL;
	show_metrics(mem);
	fclose(mem);
	if (!prom) return NULL;

	struct metric *metrics = calloc(512, sizeof(*metrics));
	if (!metrics) { free(prom); return NULL; }
	int nmetrics = 0;
	char *save = NULL;
	for (char *line = strtok_r(prom, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
		parse_prom_line(line, &metrics, &nmetrics);
	free(prom);

	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;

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

	char hostname[128] = "unknown";
	gethostname(hostname, sizeof(hostname) - 1);
	hostname[sizeof(hostname) - 1] = 0;

	struct pbuf resource = {0};
	pb_put_kv(&resource, 1, "service.name", "wifictl-telemetry");
	pb_put_kv(&resource, 1, "host.name", hostname);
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

static int post_https(const char *url, const struct config *cfg, const char *body, size_t body_len)
{
	int use_tls = strncmp(url, "https://", 8) == 0;
	const char *p = strstr(url, "://");
	if (!p) return -1;
	p += 3;
	const char *slash = strchr(p, '/');
	char hostport[256];
	const char *path = "/v1/metrics";
	if (slash) {
		size_t n = (size_t)(slash - p);
		if (n >= sizeof(hostport)) return -1;
		memcpy(hostport, p, n); hostport[n] = 0;
		path = slash;
	} else {
		snprintf(hostport, sizeof(hostport), "%s", p);
	}
	char host[256];
	snprintf(host, sizeof(host), "%s", hostport);
	char port[16] = "443";
	char *colon = strchr(host, ':');
	if (colon) {
		snprintf(port, sizeof(port), "%s", colon + 1);
		*colon = 0;
	}

	SSL_CTX *ctx = NULL;
	BIO *bio = NULL;
	if (use_tls) {
		ctx = SSL_CTX_new(TLS_client_method());
		if (!ctx) return -1;
		SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
		if (!cfg->ca || SSL_CTX_load_verify_locations(ctx, cfg->ca, NULL) != 1) {
			SSL_CTX_free(ctx); return -1;
		}
		if (!cfg->cert || SSL_CTX_use_certificate_chain_file(ctx, cfg->cert) != 1) {
			SSL_CTX_free(ctx); return -1;
		}
		if (!cfg->key || SSL_CTX_use_PrivateKey_file(ctx, cfg->key, SSL_FILETYPE_PEM) != 1) {
			SSL_CTX_free(ctx); return -1;
		}
		bio = BIO_new_ssl_connect(ctx);
		if (!bio) { SSL_CTX_free(ctx); return -1; }
		SSL *ssl = NULL;
		BIO_get_ssl(bio, &ssl);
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
		BIO_set_conn_hostname(bio, hostport);
		if (BIO_do_connect(bio) <= 0 || BIO_do_handshake(bio) <= 0) {
			BIO_free_all(bio); SSL_CTX_free(ctx); return -1;
		}
	} else {
		bio = BIO_new_connect(host);
		if (!bio) return -1;
		BIO_set_conn_port(bio, port);
		if (BIO_do_connect(bio) <= 0) {
			BIO_free_all(bio); return -1;
		}
	}
	char hdr[1024];
	int hlen = snprintf(hdr, sizeof(hdr),
		"POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-protobuf\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
		path, host, body_len);
	if (BIO_write(bio, hdr, hlen) != hlen || BIO_write(bio, body, (int)body_len) != (int)body_len) {
		BIO_free_all(bio); if (ctx) SSL_CTX_free(ctx); return -1;
	}
	char resp[512];
	int r = BIO_read(bio, resp, sizeof(resp) - 1);
	int ok = 0;
	if (r > 0) { resp[r] = 0; ok = strstr(resp, " 200 ") != NULL; }
	BIO_free_all(bio);
	if (ctx) SSL_CTX_free(ctx);
	return ok ? 0 : -1;
}

int main(int argc, char **argv)
{
	const char *config_path = (argc > 1) ? argv[1] : "/etc/wifictl/telemetry.conf";
	struct config cfg;
	if (load_config(config_path, &cfg) < 0) {
		fprintf(stderr, "cannot read config %s\n", config_path);
		return 1;
	}
	for (;;) {
		size_t len = 0;
		char *body = collect_otlp(&len);
		if (body) {
			for (int i = 0; i < cfg.endpoint_count; i++) {
				if (post_https(cfg.endpoints[i], &cfg, body, len) < 0)
					fprintf(stderr, "OTLP push failed: %s\n", cfg.endpoints[i]);
			}
			free(body);
		}
		usleep((useconds_t)cfg.interval_ms * 1000);
	}
	return 0;
}

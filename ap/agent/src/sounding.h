#ifndef WAVETAIL_SOUNDING_H
#define WAVETAIL_SOUNDING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <json-c/json.h>

/* Active AP-to-AP CSI sounding.
 *
 * Each AP radio creates one managed client vif ("sounding station") with a
 * deterministic MAC and associates it to a peer AP's chosen BSS. The peer AP
 * then sends small unicast Ethernet frames to that associated station; the
 * 802.11 transmit path emits them as QoS Data frames with the peer's BSSID
 * as transmitter address, which every other AP radio on the channel can
 * measure with mt76 CSI. This gives floor verification real over-the-air
 * frames without requiring real clients.
 */
#define SOUNDING_MAX 16
#define SOUNDING_PROBE_ETHERTYPE 0x88b5
#define SOUNDING_PROBE_LEN 64
#define SOUNDING_TX_INTERVAL_MS 200

struct sounding_cfg {
	char local_ifname[32];
	char local_bssid[18];
	char peer_bssid[18];
	char ssid[64];
	char key[128];
	uint32_t frequency_mhz;
	char sta_mac[18];
	char target_sta_mac[18];
	char band[8];
};

void sounding_init(void);
void sounding_shutdown(void);
void sounding_apply(struct json_object *root);

/* Pure helpers exposed for unit tests. */
bool sounding_valid_cfg(const struct sounding_cfg *cfg);
bool sounding_is_sta_mac(const char *mac);
bool sounding_build_wpa_config(char *out, size_t outlen,
			       const struct sounding_cfg *cfg);
void sounding_build_probe_frame(uint8_t out[SOUNDING_PROBE_LEN],
				const uint8_t src[6], const uint8_t dst[6],
				uint32_t seq);

#endif /* WAVETAIL_SOUNDING_H */

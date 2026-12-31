/* Unit tests for active AP-to-AP CSI sounding configuration/frame helpers.
 * References: IEEE 802.11-2020 §9.2.4.1.3/§9.2.4.5 (QoS Data frame fields)
 * and docs/spec/csi-cfr-bearing.md (active sounding). */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "sounding.h"

static struct sounding_cfg valid_cfg(void)
{
	struct sounding_cfg c;
	memset(&c, 0, sizeof(c));
	snprintf(c.local_ifname, sizeof(c.local_ifname), "w5v102");
	snprintf(c.local_bssid, sizeof(c.local_bssid), "02:00:00:00:00:01");
	snprintf(c.peer_bssid, sizeof(c.peer_bssid), "02:00:00:00:00:02");
	snprintf(c.ssid, sizeof(c.ssid), "lab-5g");
	snprintf(c.key, sizeof(c.key), "wifictl-lab-test-key");
	c.frequency_mhz = 5180;
	snprintf(c.sta_mac, sizeof(c.sta_mac), "02:57:54:00:00:01");
	snprintf(c.target_sta_mac, sizeof(c.target_sta_mac), "02:57:54:00:00:02");
	snprintf(c.band, sizeof(c.band), "5g");
	return c;
}

static void test_validation(void)
{
	struct sounding_cfg c = valid_cfg();
	assert(sounding_valid_cfg(&c));
	c.key[0] = '\0';
	assert(!sounding_valid_cfg(&c));
	c = valid_cfg();
	snprintf(c.ssid, sizeof(c.ssid), "bad\"ssid");
	assert(!sounding_valid_cfg(&c));
	c = valid_cfg();
	snprintf(c.peer_bssid, sizeof(c.peer_bssid), "not-a-mac");
	assert(!sounding_valid_cfg(&c));
	c = valid_cfg();
	c.frequency_mhz = 100;
	assert(!sounding_valid_cfg(&c));
	c = valid_cfg();
	snprintf(c.local_ifname, sizeof(c.local_ifname), "bad;name");
	assert(!sounding_valid_cfg(&c));
	c = valid_cfg();
	snprintf(c.local_ifname, sizeof(c.local_ifname), "wtsnd0");
	assert(!sounding_valid_cfg(&c));
	c = valid_cfg();
	snprintf(c.band, sizeof(c.band), "5g\n");
	assert(!sounding_valid_cfg(&c));
	c = valid_cfg();
	snprintf(c.sta_mac, sizeof(c.sta_mac), "03:57:54:00:00:01");
	assert(!sounding_valid_cfg(&c));
	c = valid_cfg();
	memset(c.key, 'a', 64);
	c.key[64] = '\0';
	assert(sounding_valid_cfg(&c));
	memset(c.key, 'z', 64);
	c.key[64] = '\0';
	assert(!sounding_valid_cfg(&c));
}

static void test_wpa_config(void)
{
	struct sounding_cfg c = valid_cfg();
	char buf[1024];
	assert(sounding_build_wpa_config(buf, sizeof(buf), &c));
	assert(strstr(buf, "ssid=\"lab-5g\""));
	assert(strstr(buf, "bssid=02:00:00:00:00:02"));
	assert(strstr(buf, "psk=\"wifictl-lab-test-key\""));
	assert(strstr(buf, "scan_freq=5180"));
	assert(strstr(buf, "freq_list=5180"));
	assert(!sounding_build_wpa_config(buf, 32, &c));
}

static void test_probe_frame(void)
{
	uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};
	uint8_t dst[6] = {0x02, 0, 0, 0, 0, 2};
	uint8_t frame[SOUNDING_PROBE_LEN];
	sounding_build_probe_frame(frame, src, dst, 0x11223344u);
	assert(memcmp(frame, dst, 6) == 0);
	assert(memcmp(frame + 6, src, 6) == 0);
	assert(frame[12] == 0x88 && frame[13] == 0xb5);
	assert(memcmp(frame + 14, "WTSS", 4) == 0);
	assert(frame[18] == 0x44 && frame[19] == 0x33 &&
	       frame[20] == 0x22 && frame[21] == 0x11);
	for (int i = 22; i < SOUNDING_PROBE_LEN; i++)
		assert(frame[i] == 0);
}

int main(void)
{
	test_validation();
	test_wpa_config();
	test_probe_frame();
	printf("sounding helpers OK\n");
	return 0;
}

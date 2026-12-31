/*
 * Host tests for CSI/CFR vector-bearing phase estimation and CFR parsing.
 *
 * Protocol references: IEEE 802.11-2020 §19.3.11 (CSI feedback/beamforming)
 * and the ath12k CFR metadata layout documented in ap/agent/src/cfr_obs.h.
 */
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "bearing_obs.h"
#include "cfr_obs.h"

static void test_iq_phase(void)
{
	enum { N = 64 };
	int16_t i0[N], q0[N], i1[N], q1[N];
	double theta = 0.6;   /* ~34.4 deg */
	double slope = 0.03;  /* linear chain-delay slope */
	for (int k = 0; k < N; k++) {
		double p = theta + slope * ((double)k - (N - 1) * 0.5);
		i0[k] = 1200;
		q0[k] = 0;
		i1[k] = (int16_t)lround(1200.0 * cos(p));
		q1[k] = (int16_t)lround(1200.0 * sin(p));
	}
	int32_t phase = 0;
	uint32_t sigma = 0;
	assert(bearing_phase_from_iq(i0, q0, i1, q1, N, &phase, &sigma));
	double got = (double)phase / 1000.0;
	double want = theta * 180.0 / BEARING_PI;
	assert(fabs(got - want) < 1.5);
	assert(sigma >= 5000 && sigma <= 90000);
	assert(bearing_obs_valid(phase, sigma, 5180));

	/* Too few tones and silent input are rejected. */
	assert(!bearing_phase_from_iq(i0, q0, i1, q1, 4, &phase, &sigma));
	int16_t zi[N] = {0}, zq[N] = {0};
	assert(!bearing_phase_from_iq(zi, zq, zi, zq, N, &phase, &sigma));

	/* Wrapped angle near -pi normalises into (-180, 180]. */
	assert(bearing_rad_to_mdeg(3.5 * BEARING_PI) <= 180000);
	assert(bearing_rad_to_mdeg(-3.5 * BEARING_PI) > -180000);
	assert(bearing_rad_to_mdeg(INFINITY) == 0);
	assert(bearing_wrap_pi(NAN) == 0.0);
}

static void test_cfr_chains_and_record(void)
{
	int32_t phase = 0;
	uint32_t sigma = 0;
	assert(bearing_phase_from_cfr_chains(350, 10, &phase, &sigma));
	assert(phase == 20000);
	assert(bearing_phase_from_cfr_chains(10, 350, &phase, &sigma));
	assert(phase == -20000);
	assert(!bearing_obs_valid(200000, 20000, 5180));
	assert(!bearing_obs_valid(0, 1000, 5180));
	assert(!bearing_obs_valid(0, 20000, 1000));

	struct wavetail_cfr_header h;
	memset(&h, 0, sizeof(h));
	h.start_magic_num = WAVETAIL_CFR_START_MAGIC;
	h.cfr_metadata_version = 9;
	h.cfr_metadata_len = sizeof(h.meta);
	h.meta.center_freq1 = 5180;
	h.meta.num_rx_chain = 3;
	h.meta.chain_phase[0] = 10;
	h.meta.chain_phase[1] = 55;
	uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 0x42 };
	memcpy(h.meta.peer_addr.su_peer_addr, mac, 6);
	uint32_t end = WAVETAIL_CFR_END_MAGIC;
	uint8_t buf[sizeof(h) + sizeof(end)];
	memcpy(buf, &h, sizeof(h));
	memcpy(buf + sizeof(h), &end, sizeof(end));

	uint32_t freq = 0;
	assert(cfr_obs_parse(buf, sizeof(buf), mac, &phase, &sigma, &freq));
	assert(phase == 45000);
	assert(freq == 5180);
	assert(sigma >= 5000);

	uint8_t other[6] = { 0x02, 0, 0, 0, 0, 0x43 };
	assert(!cfr_obs_parse(buf, sizeof(buf), other, &phase, &sigma, &freq));
	h.meta.is_mu_ppdu = 1;
	memcpy(buf, &h, sizeof(h));
	assert(!cfr_obs_parse(buf, sizeof(buf), mac, &phase, &sigma, &freq));
	h.meta.is_mu_ppdu = 0;
	h.cfr_metadata_version = 4;
	memcpy(buf, &h, sizeof(h));
	assert(!cfr_obs_parse(buf, sizeof(buf), mac, &phase, &sigma, &freq));
	h.cfr_metadata_version = 10;
	memcpy(buf, &h, sizeof(h));
	end = WAVETAIL_CFR_END_MAGIC;
	memcpy(buf + sizeof(h), &end, sizeof(end));
	assert(!cfr_obs_parse(buf, sizeof(buf), mac, &phase, &sigma, &freq));
	h.cfr_metadata_version = 9;
	h.cfr_metadata_len = 8;
	memcpy(buf, &h, sizeof(h));
	assert(!cfr_obs_parse(buf, sizeof(buf), mac, &phase, &sigma, &freq));
	h.cfr_metadata_len = sizeof(h.meta);
	h.meta.length = 16;
	memcpy(buf, &h, sizeof(h));
	assert(!cfr_obs_parse(buf, sizeof(buf), mac, &phase, &sigma, &freq));
	h.meta.length = 0;
	memcpy(buf, &h, sizeof(h));
	end = 0x12345678u;
	memcpy(buf + sizeof(h), &end, sizeof(end));
	assert(!cfr_obs_parse(buf, sizeof(buf), mac, &phase, &sigma, &freq));

	/* Stream parser resynchronises over garbage and rejects partial data. */
	end = WAVETAIL_CFR_END_MAGIC;
	memcpy(buf + sizeof(h), &end, sizeof(end));
	uint8_t stream[512];
	size_t stream_len = 0;
	const uint8_t garbage[3] = { 0x11, 0x22, 0x33 };
	memcpy(stream, garbage, sizeof(garbage));
	stream_len += sizeof(garbage);
	memcpy(stream + stream_len, buf, sizeof(buf));
	stream_len += sizeof(buf);
	uint8_t stream2[512];
	memcpy(stream2, stream, stream_len);
	size_t len2 = stream_len;
	phase = 0;
	freq = 0;
	assert(cfr_obs_take_record(stream, &stream_len, sizeof(stream), mac,
				   &phase, &sigma, &freq));
	assert(phase == 45000 && freq == 5180);
	assert(stream_len == 0);
	/* Partial/truncated record stays buffered and reports no match yet. */
	len2 = sizeof(buf) - 4;
	memcpy(stream2, buf, len2);
	assert(!cfr_obs_take_record(stream2, &len2, sizeof(stream2), mac,
				    &phase, &sigma, &freq));
	assert(len2 == sizeof(buf) - 4);
}

static void fill_cfr_payload(uint8_t *buf, size_t n, int layout, double theta_deg)
{
	struct wavetail_cfr_header *h = (struct wavetail_cfr_header *)buf;
	uint8_t *data = buf + sizeof(*h);
	size_t total = n * 8u;
	memset(buf, 0, sizeof(*h) + 32u + total + 4u);
	h->start_magic_num = WAVETAIL_CFR_START_MAGIC;
	h->cfr_metadata_version = 9;
	h->cfr_metadata_len = sizeof(h->meta);
	h->meta.center_freq1 = 5180;
	h->meta.num_rx_chain = 3;
	h->meta.length = (uint32_t)(32u + total);
	/* Deliberately null firmware phase metadata; payload must win. */
	h->meta.chain_phase[0] = 0xffff;
	h->meta.chain_phase[1] = 0xffff;
	uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 0x42 };
	memcpy(h->meta.peer_addr.su_peer_addr, mac, 6);
	uint16_t info0 = (uint16_t)((8u << 8) | 0xbau);
	uint16_t total16 = (uint16_t)total;
	memcpy(data, &info0, 2);
	memcpy(data + 8, &total16, 2);
	uint8_t *p = data + 32u;
	double center = (double)(n - 1u) * 0.5;
	double slope = 0.02;
	for (size_t k = 0; k < n; k++) {
		double ph = (theta_deg * BEARING_PI / 180.0) +
			    slope * ((double)k - center);
		int16_t i0 = 1200, q0 = 0;
		int16_t i1 = (int16_t)lround(1200.0 * cos(ph));
		int16_t q1 = (int16_t)lround(1200.0 * sin(ph));
		size_t c0 = layout == 0 ? 2u * k : k;
		size_t c1 = layout == 0 ? 2u * k + 1u : n + k;
		memcpy(p + c0 * 4u, &i0, 2);
		memcpy(p + c0 * 4u + 2u, &q0, 2);
		memcpy(p + c1 * 4u, &i1, 2);
		memcpy(p + c1 * 4u + 2u, &q1, 2);
	}
	uint32_t end = WAVETAIL_CFR_END_MAGIC;
	memcpy(data + h->meta.length, &end, 4);
}

static void test_cfr_payload_layouts_and_null(void)
{
	uint8_t buf[2048];
	uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 0x42 };
	for (int layout = 0; layout < 2; layout++) {
		fill_cfr_payload(buf, 64, layout, 30.0);
		int32_t phase = 0;
		uint32_t sigma = 0, freq = 0;
		assert(cfr_obs_parse(buf, sizeof(buf), mac, &phase, &sigma, &freq));
		double got = (double)phase / 1000.0;
		assert(fabs(got - 30.0) < 2.0);
		assert(freq == 5180);
		assert(sigma >= 5000 && sigma <= 90000);
	}
	/* Metadata fallback must reject null/equal sentinel values. */
	struct wavetail_cfr_header h;
	memset(&h, 0, sizeof(h));
	h.start_magic_num = WAVETAIL_CFR_START_MAGIC;
	h.cfr_metadata_version = 9;
	h.cfr_metadata_len = sizeof(h.meta);
	h.meta.center_freq1 = 5180;
	h.meta.num_rx_chain = 3;
	memcpy(h.meta.peer_addr.su_peer_addr, mac, 6);
	h.meta.chain_phase[0] = 0xffff;
	h.meta.chain_phase[1] = 0xffff;
	uint32_t end = WAVETAIL_CFR_END_MAGIC;
	uint8_t rec[sizeof(h) + 4];
	memcpy(rec, &h, sizeof(h));
	memcpy(rec + sizeof(h), &end, 4);
	int32_t phase = 0;
	uint32_t sigma = 0, freq = 0;
	assert(!cfr_obs_parse(rec, sizeof(rec), mac, &phase, &sigma, &freq));
	h.meta.chain_phase[0] = 0;
	h.meta.chain_phase[1] = 0;
	memcpy(rec, &h, sizeof(h));
	memcpy(rec + sizeof(h), &end, 4);
	assert(!cfr_obs_parse(rec, sizeof(rec), mac, &phase, &sigma, &freq));
	/* A record shorter than header+end magic must not read past the
	 * supplied buffer even when metadata length is zero. */
	h.meta.length = 0;
	uint8_t shortbuf[sizeof(h)];
	memcpy(shortbuf, &h, sizeof(h));
	assert(!cfr_obs_parse(shortbuf, sizeof(shortbuf), mac,
			      &phase, &sigma, &freq));
}

int main(void)
{
	test_iq_phase();
	test_cfr_chains_and_record();
	test_cfr_payload_layouts_and_null();
	printf("bearing_obs tests passed\n");
	return 0;
}

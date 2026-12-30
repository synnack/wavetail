/*
 * wavetail-agent - 802.11mc/802.11az range conversion helpers.
 *
 * Hostapd delivers an 802.11k FTM Range Report with ranges in units of
 * 1/4096 m and an error exponent. The agent normalizes both to millimetres
 * before sending them to the controller, independent of whether the
 * underlying measurement was 802.11mc FTM or 802.11az NGP.
 *
 * Protocol references: 802.11-2020 §11.10.9.11 (FTM Range report),
 * §9.4.2.21.18/Figure 9-281 (Range Entry), Figure 9-282 (Range field units
 * 1/4096 m and Max Range Error Exponent 2^(e-13) m).
 */
#ifndef WAVETAIL_RANGE_OBS_H
#define WAVETAIL_RANGE_OBS_H

#include <stdbool.h>
#include <stdint.h>

/* 802.11-2020 Figure 9-282: Range is a 24-bit field in 1/4096 m units. */
static inline uint32_t range_raw_to_mm(uint32_t raw)
{
	return (uint32_t)(((uint64_t)raw * 1000u + 2048u) / 4096u);
}

/* Max Range Error Exponent: 0 means unknown, 1..25 encode 2^(e-13) m
 * (25 = 4096 m or higher); 26..255 are reserved and treated as unknown. */
static inline uint32_t range_error_exp_to_mm(uint32_t exp)
{
	if (exp == 0 || exp > 25)
		return 0;
	if (exp >= 13) {
		uint64_t mm = (uint64_t)1000u << (exp - 13);
		return mm > UINT32_MAX ? UINT32_MAX : (uint32_t)mm;
	}
	uint32_t shift = 13u - exp;
	return (1000u + ((1u << shift) - 1u)) >> shift;
}

/* Validate a parsed range observation before it enters the controller wire
 * format. Distance must be positive and within the 802.11mc 24-bit range
 * bound; an unknown error (0 mm) is allowed. */
static inline bool range_obs_valid(uint32_t distance_mm, uint32_t error_mm)
{
	return distance_mm > 0 && distance_mm <= 4096000u && error_mm <= 4096000u;
}

#endif /* WAVETAIL_RANGE_OBS_H */

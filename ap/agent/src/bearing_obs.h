/*
 * wavetail-agent - CSI/CFR vector-bearing phase estimation.
 *
 * A two-chain receiver gives one cross-chain phase difference per
 * subcarrier. The controller turns that phase into a bearing likelihood
 * (sin(theta) is symmetric about the array axis, so two rays in 2D / a cone
 * in 3D) after applying the per-AP, per-band calibration from fleet config.
 *
 * This module only estimates the raw phase difference and its uncertainty;
 * all geometric calibration stays on the controller. The math is pure so it
 * is host-testable (tests/bearing_obs_test.c).
 */
#ifndef WAVETAIL_BEARING_OBS_H
#define WAVETAIL_BEARING_OBS_H

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BEARING_MIN_TONES 8
#define BEARING_MAX_TONES 2048
#define BEARING_PI 3.14159265358979323846
#define BEARING_MIN_SIGMA_MDEG 5000
#define BEARING_MAX_SIGMA_MDEG 90000

static inline double bearing_wrap_pi(double a)
{
	if (!isfinite(a))
		return 0.0;
	double two_pi = 2.0 * BEARING_PI;
	a = fmod(a + BEARING_PI, two_pi);
	if (a < 0.0)
		a += two_pi;
	return a - BEARING_PI;
}

static inline int32_t bearing_rad_to_mdeg(double rad)
{
	if (!isfinite(rad))
		return 0;
	double deg = bearing_wrap_pi(rad) * 180.0 / BEARING_PI;
	long v = lround(deg * 1000.0);
	if (v > 180000)
		v -= 360000;
	if (v <= -180000)
		v += 360000;
	return (int32_t)v;
}

/* Estimate cross-chain phase (chain 1 relative to chain 0) from two
 * per-subcarrier I/Q arrays. The cross product cancels common TX phase and
 * CFO; a weighted linear fit across subcarriers removes the chain delay
 * slope and evaluates the intercept at the channel centre. Returns false
 * when too few usable tones exist or the fit is degenerate. */
static inline bool bearing_phase_from_iq_fit(const int16_t *i0, const int16_t *q0,
					     const int16_t *i1, const int16_t *q1,
					     size_t n,
					     int32_t *phase_mdeg,
					     uint32_t *sigma_mdeg,
					     double *rms_deg_out)
{
	if (!i0 || !q0 || !i1 || !q1 || !phase_mdeg || !sigma_mdeg)
		return false;
	if (n < BEARING_MIN_TONES || n > BEARING_MAX_TONES)
		return false;

	const double center = ((double)n - 1.0) * 0.5;
	double sw = 0.0, sx = 0.0, sxx = 0.0, sy = 0.0, sxy = 0.0;
	double prev_raw = 0.0, prev_unwrapped = 0.0;
	bool have_prev = false;
	size_t used = 0;

	for (size_t k = 0; k < n; k++) {
		double a_re = (double)i0[k], a_im = (double)q0[k];
		double b_re = (double)i1[k], b_im = (double)q1[k];
		double m0 = a_re * a_re + a_im * a_im;
		double m1 = b_re * b_re + b_im * b_im;
		if (m0 < 16.0 || m1 < 16.0)
			continue;
		/* H1 * conj(H0) */
		double c_re = b_re * a_re + b_im * a_im;
		double c_im = b_im * a_re - b_re * a_im;
		double raw = atan2(c_im, c_re);
		double unwrapped;
		if (!have_prev) {
			unwrapped = raw;
			have_prev = true;
		} else {
			unwrapped = prev_unwrapped + bearing_wrap_pi(raw - prev_raw);
		}
		prev_raw = raw;
		prev_unwrapped = unwrapped;
		double weight = sqrt(m0 * m1);
		double x = (double)k - center;
		sw += weight;
		sx += weight * x;
		sxx += weight * x * x;
		sy += weight * unwrapped;
		sxy += weight * x * unwrapped;
		used++;
	}
	if (used < BEARING_MIN_TONES)
		return false;
	double denom = sw * sxx - sx * sx;
	if (fabs(denom) < 1e-12)
		return false;
	double slope = (sw * sxy - sx * sy) / denom;
	double intercept = (sy - slope * sx) / sw;

	/* Residual spread around the fitted phase line -> angular sigma. */
	double err = 0.0;
	for (size_t k = 0; k < n; k++) {
		double a_re = (double)i0[k], a_im = (double)q0[k];
		double b_re = (double)i1[k], b_im = (double)q1[k];
		double m0 = a_re * a_re + a_im * a_im;
		double m1 = b_re * b_re + b_im * b_im;
		if (m0 < 16.0 || m1 < 16.0)
			continue;
		double c_re = b_re * a_re + b_im * a_im;
		double c_im = b_im * a_re - b_re * a_im;
		double raw = atan2(c_im, c_re);
		double predicted = intercept + slope * ((double)k - center);
		double diff = raw - predicted;
		while (diff > BEARING_PI)
			diff -= 2.0 * BEARING_PI;
		while (diff < -BEARING_PI)
			diff += 2.0 * BEARING_PI;
		double weight = sqrt(m0 * m1);
		err += weight * diff * diff;
	}
	double rms_deg = sqrt(err / sw) * 180.0 / BEARING_PI;
	if (rms_deg_out)
		*rms_deg_out = rms_deg;
	double sigma_deg = rms_deg;
	if (sigma_deg < 5.0)
		sigma_deg = 5.0;
	if (sigma_deg > 90.0)
		sigma_deg = 90.0;
	*phase_mdeg = bearing_rad_to_mdeg(intercept);
	*sigma_mdeg = (uint32_t)lround(sigma_deg * 1000.0);
	return true;
}

static inline bool bearing_phase_from_iq(const int16_t *i0, const int16_t *q0,
					 const int16_t *i1, const int16_t *q1,
					 size_t n,
					 int32_t *phase_mdeg,
					 uint32_t *sigma_mdeg)
{
	return bearing_phase_from_iq_fit(i0, q0, i1, q1, n, phase_mdeg,
					 sigma_mdeg, NULL);
}

/* Convert two firmware-reported chain phases (degrees, 0..360) into the
 * same signed cross-chain phase convention. */
static inline bool bearing_phase_from_cfr_chains(uint16_t phase0_deg,
						 uint16_t phase1_deg,
						 int32_t *phase_mdeg,
						 uint32_t *sigma_mdeg)
{
	if (!phase_mdeg || !sigma_mdeg)
		return false;
	/* 0xffff is the firmware's "no phase measurement" sentinel; all-zero
	 * chains are likewise a null capture, not a broadside bearing. */
	if (phase0_deg == 0xffffu || phase1_deg == 0xffffu ||
	    (phase0_deg == 0u && phase1_deg == 0u))
		return false;
	double p0 = (double)(phase0_deg % 360u);
	double p1 = (double)(phase1_deg % 360u);
	double diff = p1 - p0;
	while (diff > 180.0)
		diff -= 360.0;
	while (diff <= -180.0)
		diff += 360.0;
	*phase_mdeg = (int32_t)lround(diff * 1000.0);
	/* Firmware per-chain phase is not a calibrated phase-difference
	 * observable; keep a conservative angular uncertainty. */
	*sigma_mdeg = 20000;
	return true;
}

static inline bool bearing_obs_valid(int32_t phase_mdeg, uint32_t sigma_mdeg,
				     uint32_t freq_mhz)
{
	if (phase_mdeg < -180000 || phase_mdeg > 180000)
		return false;
	if (sigma_mdeg < (uint32_t)BEARING_MIN_SIGMA_MDEG ||
	    sigma_mdeg > (uint32_t)BEARING_MAX_SIGMA_MDEG)
		return false;
	return freq_mhz >= 2400u && freq_mhz <= 7125u;
}

#endif /* WAVETAIL_BEARING_OBS_H */

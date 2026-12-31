/*
 * 802.11k beacon report request parameters for client localization.
 *
 * Beacon table mode (2) reports every BSS the client already has in its scan
 * cache without off-channel tuning, but some clients do not advertise table
 * support and hostapd rejects mode 2 for them. Fall back to active mode (1),
 * then passive mode (0), on the serving channel so those clients still report
 * neighboring BSSes.
 *
 * Protocol references: 802.11-2020 §11.10.9.1 (Beacon report request/
 * response), §9.4.2.21.7 (Measurement Report field), §9.4.2.37 (RCPI).
 */
#ifndef WAVETAIL_LOCATE_REQ_H
#define WAVETAIL_LOCATE_REQ_H

#include <stdbool.h>
#include <string.h>

static inline int locate_req_attempts(void)
{
	return 3;
}

static inline int locate_req_mode(int attempt)
{
	if (attempt == 0)
		return 2;
	if (attempt == 1)
		return 1;
	return 0;
}

static inline int locate_req_duration(int mode)
{
	if (mode == 2)
		return 20;
	if (mode == 1)
		return 50;
	return 300;
}

/* Target only the client's serving BSS when the controller supplied its
 * ifname; otherwise fall back to probing every interface (legacy payloads). */
static inline bool locate_req_iface_selected(const char *want, const char *iface)
{
	if (!want || !*want)
		return true;
	return iface && strcmp(want, iface) == 0;
}

/* A wildcard bearing-only locate request must visit every distinct
 * (op_class, channel) band once instead of once per BSS on that band. */
static inline bool locate_req_multi_band(const char *want_iface, bool bearing,
					 bool beacon, bool ranging)
{
	return (!want_iface || !*want_iface) && bearing && !beacon && !ranging;
}

static inline bool locate_req_band_seen(const unsigned int *op_class,
					const unsigned int *channel, int count,
					unsigned int op, unsigned int ch)
{
	for (int i = 0; i < count; i++) {
		if (op_class[i] == op && channel[i] == ch)
			return true;
	}
	return false;
}

#endif

/*
 * wavetail-agent - CSI/CFR bearing capture worker.
 *
 * Capture is requested on locate requests for the serving interface. The
 * worker runs off the uloop thread (a short capture can wait for a frame)
 * and posts compact phase observations back to the main loop through a
 * pipe, so authentication/EAP traffic is never blocked. Results are
 * reported to both controllers as /v1/agent/bearing-report.
 */
#ifndef WAVETAIL_BEARING_CAPTURE_H
#define WAVETAIL_BEARING_CAPTURE_H

#include <stdbool.h>
#include <stdint.h>

#define BEARING_CAPTURE_MAX_OBS 4
#define BEARING_CAPTURE_MAX_TARGETS 16
/* MediaTek CSI frame-type filter value: (subtype << 2) | type. */
#define BEARING_FRAME_TYPE_BEACON 32u
#define BEARING_FRAME_TYPE_QOS_DATA 34u

struct bearing_capture_obs {
	int32_t phase_mdeg;
	uint32_t sigma_mdeg;
	uint32_t freq_mhz;
	char method[8];
};

struct bearing_capture_result {
	char mac[18];
	char iface[64];
	char bssid[18];
	uint8_t count;
	struct bearing_capture_obs obs[BEARING_CAPTURE_MAX_OBS];
};

typedef void (*bearing_capture_report_cb)(const struct bearing_capture_result *r);

void bearing_capture_init(bearing_capture_report_cb cb);
bool bearing_capture_busy(void);
bool bearing_capture_request(const char *mac, const char *iface,
			     const char *bssid, unsigned op_class,
			     unsigned channel);
bool bearing_capture_background_request(const char *iface, const char *bssid,
					unsigned op_class, unsigned channel,
					const char *const *macs, int n_macs);
bool bearing_capture_multi_request(const char *iface, const char *bssid,
				   unsigned op_class, unsigned channel,
				   const char *const *macs, int n_macs,
				   unsigned frame_type);

#endif /* WAVETAIL_BEARING_CAPTURE_H */

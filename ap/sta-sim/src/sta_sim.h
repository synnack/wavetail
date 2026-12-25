/* sta_sim — real virtual STA for scale testing.
 *
 * Each simulated client behaves like a real station against a configurable
 * BSS (psk2/psk3/wpa2/wpa3):
 *   1. open-system authentication (mgmt exchange)
 *   2. association (capture AID)
 *   3. 4-way handshake: M1 from AP -> M2 (KCK MIC) -> M3 (verify MIC,
 *      unwrap GTK with KEK) -> M4; TK live only after M3
 *   4. DHCPv4: DISCOVER -> OFFER -> REQUEST -> ACK (real xid, real ports)
 *   5. IPv6: router solicitation from EUI-64 link-local, process RA,
 *      derive SLAAC address
 *   6. answer ICMP echo (v4) and ICMPv6 echo (EUI-64) requests
 * All traffic is injected/received on a monitor vif sharing the AP's
 * channel; frames are addressed per virtual MAC. The AP sees N real
 * stations (hostapd default max_num_sta 2007).
 *
 * Cipher suites (802.11 selectors, matching controller/src/ptk.rs which
 * has exactly one GCMP variant, tag 16):
 *   psk2/wpa2 -> CCMP-128 (00-0F-AC:04)
 *   psk3/wpa3 -> GCMP-128 (00-0F-AC:08)
 * PSK AKMs always derive a 16-byte KCK/KEK and 16-byte TK; the suites
 * differ only in the cipher framing (CCMP: 8B header, 8B MIC, CCM with
 * 2-byte AAD length prefix; GCMP: 8B header, 16B tag, plain GCM AAD).
 *
 * EAPoL MIC: standard APs (hostapd) use AES-128-CMAC (descriptor v2).
 * Controller-keyed BSSes use the controller's eapol_mic, which is
 * HMAC-SHA1 (ptk.rs). M3 verification tries both and remembers which
 * matched; -m selects the M2 algorithm.
 *
 * Usage:
 *   wifictl-sta-sim -i <mon> -b <bssid> -s <ssid> -p <psk>
 *                   [-n clients] [-r start-ms] [-k suite] [-m cmac|sha1]
 *
 * Build: ap/build-package.sh sta-sim <sdk>  (host test: cc tests/sta_sim_test.c)
 */
#ifndef WIFICTL_STA_SIM_H
#define WIFICTL_STA_SIM_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

#define SIM_MAX_CLIENTS 256
#define SIM_SSID_MAX 33
#define SIM_PASS_MAX 129
#define SIM_IFACE_MAX 16

/* BSS security suite: determines AKM/cipher in the RSN IE and the uplink
 * data cipher. Key lengths are 16 bytes for both. */
typedef enum {
	SIM_SUITE_PSK2 = 0, /* WPA2-PSK (AKM 2), CCMP-128 */
	SIM_SUITE_PSK3 = 1, /* WPA3-style PSK+PMF (AKM 2, MFPC), GCMP-128 */
} sim_suite_t;

enum sim_mic {
	SIM_MIC_CMAC = 0, /* AES-128-CMAC: standard hostapd BSSes */
	SIM_MIC_SHA1 = 1, /* HMAC-SHA1: controller-keyed BSSes (ptk.rs) */
};

enum sim_state {
	SIM_IDLE = 0,
	SIM_AUTH_SENT,   /* open-system auth sent, waiting for code 0 */
	SIM_ASSOC_SENT,  /* assoc req sent, waiting for resp + AID */
	SIM_WAIT_M1,     /* associated; 4WH starts when AP sends M1 */
	SIM_SENT_M2,     /* M2 out, waiting M3 */
	SIM_CONNECTED,   /* M3 verified (TK live), M4 sent */
	SIM_DHCP_BOUND,  /* v4 address acknowledged */
	SIM_SLAAC_READY, /* v6 EUI-64 + (RA prefix if any) */
};

struct sim_client {
	uint8_t mac[6];
	uint8_t pmk[32];  /* PSK suites: PBKDF2(pass, ssid) */
	uint8_t kck[16];  /* PTK KCK (16 for both suites) */
	uint8_t kek[16];  /* PTK KEK */
	uint8_t tk[16];   /* temporal key (CCMP-128 or GCMP-128) */
	uint8_t gtk[16];  /* from M3 KDE (if the AP provides one) */
	int gtk_len;
	uint8_t anonce[32], snonce[32];
	uint64_t replay;  /* last AP replay counter */
	uint64_t pn;      /* our CCMP/GCMP packet number */
	uint16_t aid;     /* from assoc response */
	uint16_t seq;     /* mgmt frame sequence number */
	enum sim_state state;
	enum sim_mic mic; /* M2 algorithm (CLI); M3 auto-detects */
	int use_gcmp;     /* cipher: 0 = CCMP-128 (psk2), 1 = GCMP-128 (psk3) */
	/* sub-state flags driving the retry scheduler in sta_sim_main.c */
	int sent_m4, sent_discover, sent_request, sent_rs, got_offer;
	int dhcp_tries;
	uint8_t dhcp_server[4];
	uint32_t dhcp_xid;
	uint8_t spa[4];        /* IPv4 (set by DHCP ACK) */
	uint8_t eui64[8];      /* interface identifier */
	uint8_t lladdr[16];    /* fe80::EUI-64 */
	uint8_t ra_prefix[16]; /* RA PIO prefix if advertised */
	uint8_t ra_prefix_len;
	uint32_t ra_lifetime;
	time_t state_time;     /* when the current state was entered */
};

/* ---- crypto (mirrors ptk.rs; both suites use 16-byte keys) ---- */
void sim_derive_pmk(const char *passphrase, const char *ssid, uint8_t out[32]);
void sim_derive_ptk(const uint8_t pmk[32],
		    const uint8_t aa[6], const uint8_t spa[6],
		    const uint8_t anonce[32], const uint8_t snonce[32],
		    uint8_t kck[16], uint8_t kek[16], uint8_t tk[16]);
void sim_eui64(const uint8_t mac[6], uint8_t iid[8]);
void sim_linklocal(const uint8_t mac[6], uint8_t out[16]);

/* ---- frame builders: return 802.11 length, 0 on error ---- */
int sim_build_auth_req(const uint8_t mac[6], const uint8_t bssid[6],
		       uint16_t seq, uint8_t *out, int outsz);
int sim_build_assoc_req(const struct sim_client *c, const uint8_t bssid[6],
			sim_suite_t suite, const char *ssid,
			uint8_t *out, int outsz);
int sim_build_m2(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz);
int sim_build_m4(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz);
/* DHCPv4 DISCOVER (request=0) / REQUEST (request=1). */
int sim_build_dhcp(struct sim_client *c, int request, const uint8_t bssid[6],
		   uint8_t *out, int outsz);
/* IPv6 router solicitation from the client's link-local. */
int sim_build_rs(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz);
/* Encrypted uplink data frame (QoS, CCMP/GCMP): SNAP + ethertype + payload.
 * ethertype: 0x0800 IPv4, 0x86dd IPv6. */
int sim_build_data(struct sim_client *c, const uint8_t bssid[6],
		   uint16_t ethertype, const uint8_t *payload, int plen,
		   uint8_t *out, int outsz);
/* 802.11 null function frame (keepalive; refreshes AP inactivity timers). */
int sim_build_null(struct sim_client *c, const uint8_t bssid[6],
		   uint8_t *out, int outsz);

/* Decrypt a protected downlink data frame with the client's TK (or GTK for
 * multicast). Returns the plaintext after the SNAP/ethertype header (i.e.
 * the L3 packet), or 0 on failure. Exposed for tests and diagnostics. */
int sim_decrypt_data(const struct sim_client *c, const uint8_t *frame,
		     int len, uint8_t *out, int outsz);

/* Build an AP-shaped (downlink) protected data frame: addr1 = client,
 * addr2 = bssid, addr3 = src. Used by tests to emulate the AP and by
 * diagnostics; the real AP builds these. */
int sim_build_ap_data(const struct sim_client *c, const uint8_t bssid[6],
		      const uint8_t src[6], sim_suite_t suite,
		      uint16_t ethertype, const uint8_t *payload, int plen,
		      uint8_t *out, int outsz);

/* ---- frame handling: returns bytes of a reply frame to inject (into
 * reply_buf), or 0 if no reply. Side effects update the client state.
 * frame is a bare 802.11 frame (radiotap already stripped). ---- */
int sim_handle_frame(struct sim_client *c, const uint8_t bssid[6],
		     sim_suite_t suite, const char *ssid, const char *pass,
		     const uint8_t *frame, int len,
		     uint8_t *reply_buf, int reply_sz);

/* ---- identity ---- */
void sim_client_init(struct sim_client *c, const uint8_t bssid[6], int i,
		     sim_suite_t suite, const char *pass, const char *ssid,
		     const uint8_t mac_base[6]);

#endif

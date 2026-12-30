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
 * Run only on a separate STA bench with a monitor vif on the AP's channel.
 *
 * Cipher suites (802.11 selectors, matching controller/src/ptk.rs which
 * has exactly one GCMP variant, tag 16):
 *   psk2/wpa2 -> CCMP-128 (00-0F-AC:04)
 *   psk3/wpa3 -> GCMP-128 (00-0F-AC:08)
 * These names select PSK cipher profiles. SAE, Enterprise EAP and
 * protected management frames (PMF) are not implemented.
 *
 * PSK uses descriptor v2 and HMAC-SHA1-128. PSK-SHA256 uses v3 and CMAC.
 *
 * Usage:
 *   wavetail-sta-sim -i <mon> -b <bssid> -s <ssid> -p <psk>
 *                   [-n clients] [-r start-ms] [-k suite] [-m cmac|sha1]
 *
 * Build: ap/build-package.sh sta-sim <sdk>  (host tests: tests/unit.sh)
 *
 * Protocol references: 802.11-2020 §9.3.3.5/§9.3.3.11 (Association/
 * Authentication), §9.4.2.24 (RSNE), §12.5.3/§12.5.5 (CCMP/GCMP),
 * §12.7.1.3/§12.7.2/§12.7.6.4/§12.7.6.5 (keys/EAPOL-Key/4-way),
 * RFC 3394/3610/4106/4493, RFC 2131/2132, RFC 4861/4862/6106, RFC 4291.
 */
#ifndef WAVETAIL_STA_SIM_H
#define WAVETAIL_STA_SIM_H

#include <stdint.h>
#include <stddef.h>

#define SIM_MAX_CLIENTS 512

/* BSS security suite: determines AKM/cipher in the RSN IE and the uplink
 * data cipher. Key lengths are 16 bytes for both. */
typedef enum {
	SIM_SUITE_PSK2 = 0, /* WPA2-PSK (AKM 2), CCMP-128 */
	SIM_SUITE_PSK3 = 1, /* PSK with GCMP-128 */
} sim_suite_t;

enum sim_mic {
	SIM_MIC_SHA1 = 2,
	SIM_MIC_CMAC = 3,
};

enum sim_state {
	SIM_IDLE = 0,
	SIM_AUTH_SENT,   /* open-system auth sent, waiting for code 0 */
	SIM_ASSOC_SENT,  /* assoc req sent, waiting for resp + AID */
	SIM_WAIT_M1,     /* associated; 4WH starts when AP sends M1 */
	SIM_SENT_M2,     /* M2 out, waiting M3 */
	SIM_CONNECTED,   /* M3 verified (TK live), M4 sent */
	SIM_DHCP_BOUND,  /* v4 address acknowledged */
};

struct sim_client {
	uint8_t mac[6];
	uint8_t pmk[32];  /* PSK suites: PBKDF2(pass, ssid) */
	enum sim_mic mic;
	int use_gcmp;
	uint16_t seq;
	uint8_t eui64[8];
	uint8_t lladdr[16];
	uint8_t static_ip[4]; /* all zero selects DHCP */
	uint64_t now_ms; /* monotonic time of the most recent scheduler tick */
	/* Everything below is per association; clear it together on reset. */
	uint8_t kck[16];  /* PTK KCK (16 for both suites) */
	uint8_t kek[16];  /* PTK KEK */
	uint8_t pending_tk[16]; /* not installed until M3 is authenticated */
	uint8_t tk[16];   /* temporal key (CCMP-128 or GCMP-128) */
	uint8_t gtk[16];  /* from M3 KDE (if the AP provides one) */
	int gtk_len;
	uint8_t gtk_id;
	uint8_t anonce[32], snonce[32];
	uint64_t replay;  /* last AP replay counter */
	uint64_t pn;      /* our CCMP/GCMP packet number */
	uint64_t rx_pn[2][16]; /* pairwise/group, then QoS TID */
	uint16_t aid;     /* from assoc response */
	enum sim_state state;
	uint64_t next_tx, next_rs, next_keepalive, rx_deadline;
	int retries, sent_m4, sent_discover, sent_rs, got_offer;
	uint8_t dhcp_server[4];
	uint8_t dhcp_peer[6];
	uint32_t dhcp_xid;
	uint64_t renew_at, rebind_at, lease_until;
	int renewing;
	uint8_t spa[4];        /* IPv4 (set by DHCP ACK) */
	uint8_t ra_prefix[16]; /* RA PIO prefix if advertised */
	uint8_t router_ip[16], router_mac[6];
	uint64_t router_until, next_neighbor, next_arp;
	uint8_t ra_prefix_len;
	uint32_t ra_lifetime;
	uint64_t prefix_until;
	uint64_t dad_until;
	int ll_ready, slaac_ready, dad_conflict;
};

/* ---- crypto (mirrors ptk.rs; both suites use 16-byte keys) ---- */
int sim_derive_pmk(const char *passphrase, const char *ssid, uint8_t out[32]);
int sim_derive_ptk(enum sim_mic mic, const uint8_t pmk[32],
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
 * the L3 packet), or 0 on failure. If `etype` is non-NULL it receives the
 * SNAP ethertype (0x0800 IPv4, 0x0806 ARP, 0x86dd IPv6). */
int sim_decrypt_data(const struct sim_client *c, const uint8_t *frame,
		     int len, uint8_t *out, int outsz, uint16_t *etype);

/* Build an AP-shaped (downlink) protected data frame: addr1 = a1 (client
 * MAC for unicast, ff:ff:ff:ff:ff:ff for broadcast), addr2 = bssid,
 * addr3 = src. Used by tests to emulate the AP. */
int sim_build_ap_data_to(const struct sim_client *c, const uint8_t bssid[6],
			 const uint8_t a1[6], const uint8_t src[6],
			 sim_suite_t suite, uint16_t ethertype,
			 const uint8_t *payload, int plen,
			 uint8_t *out, int outsz);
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

/* Band for association capabilities: set via -B before client init. */
extern int sim_band_5g;

/* ---- identity ---- */
void sim_client_reset(struct sim_client *c);
void sim_client_tx_failed(struct sim_client *c);
int sim_client_tick(struct sim_client *c, const uint8_t bssid[6], const char *ssid,
		    uint64_t now_ms, uint8_t *out, int outsz);
int sim_mac_suffix_even(int idx);
/* Pick an ACK/MUAR slot: free or settled owner first, otherwise rotate so
 * a full table of unsettled clients can never deadlock new associations. */
static inline int sim_ack_pick_slot(const int *owner,
				    const unsigned char *settled,
				    int nslots, unsigned int *next)
{
	if (nslots <= 0) return -1;
	for (int i = 0; i < nslots; i++)
		if (owner[i] < 0 || settled[i]) return i;
	return (int)((*next)++ % (unsigned int)nslots);
}
int sim_client_init_pmk(struct sim_client *c, const uint8_t bssid[6], int i,
			sim_suite_t suite, const uint8_t pmk[32], const uint8_t mac_base[6]);
int sim_client_init(struct sim_client *c, const uint8_t bssid[6], int i,
		     sim_suite_t suite, const char *pass, const char *ssid,
		     const uint8_t mac_base[6]);

#endif

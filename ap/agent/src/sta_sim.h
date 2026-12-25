/* sta_sim — controller-keyed STA simulator for scale testing.
 *
 * Emulates N client stations against a controller-keyed BSS WITHOUT
 * associating: for each simulated MAC it derives the PMK from the BSS
 * passphrase (PBKDF2-SHA1), completes the 4-way handshake over monitor
 * injection (M2 in response to the AP's M1, parses M3 for the GTK and
 * confirms the TK), then injects CCMP-encrypted frames (ARP with matching
 * SHA/SPA). From that point the traffic flows the exact production path:
 * mt76 raw hook -> wifictl0 -> gre -> controller decrypt by TK -> dataplane
 * -> bindings -> EVPN Type-2 -> user table. No controller or driver changes.
 *
 * Usage: sta_sim -i <mon-iface> -b <bssid> -s <ssid> -p <passphrase> [-c <ch>] -n <clients> [-r <rate-ms>]
 *
 * Build (host tests): cc -Wall -Wextra -Werror -o sta_sim_test sta_sim_test.c sta_sim_core.c
 * Build (AP): cross-compiled via ap/build-package.sh (links openssl, no json-c needed)
 */

#include <stdint.h>
#include <stddef.h>
#include <time.h>

/* ---- sizing ---- */
#define SIM_MAX_CLIENTS 256
/* Per-client state machine */
enum sim_state {
	SIM_IDLE = 0,     /* no PMK derived yet */
	SIM_WAIT_M1,      /* listening for the AP's M1 */
	SIM_SENT_M2,      /* M2 injected, waiting for M3 */
	SIM_CONNECTED,    /* TK installed, injecting traffic */
};
struct sim_client {
	uint8_t mac[6];
	uint8_t pmk[32];
	uint8_t kck[16];
	uint8_t kek[16];
	uint8_t tk[16];
	uint8_t anonce[32];
	uint8_t snonce[32];
	uint64_t replay;      /* last replay counter seen */
	uint64_t pn;          /* our TX packet number for CCMP */
	enum sim_state state;
	uint8_t spa[4];       /* our simulated IPv4 */
};

/* ---- core (shared with tests, no globals) ---- */

/* 802.11i PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32) */
void sim_derive_pmk(const char *passphrase, const char *ssid, uint8_t out[32]);

/* PTK = PRF-512(PMK, "Pairwise key expansion",
 *               min(AA,SPA)||max(AA,SPA)||min(ANonce,SNonce)||max(ANonce,SNonce))
 * Layout: KCK(0..16) KEK(16..32) TK(32..48). Matches ptk.rs derive_ptk(). */
void sim_derive_ptk(const uint8_t pmk[32],
		    const uint8_t aa[6], const uint8_t spa[6],
		    const uint8_t anonce[32], const uint8_t snonce[32],
		    uint8_t kck[16], uint8_t kek[16], uint8_t tk[16]);

/* Build an EAPoL-Key M2 (802.11 data frame, addr1=bssid addr2=client):
 * key_info = ver|PAIRWISE|MIC, SNonce, zeroed GTK KDE (none), MIC over KCK.
 * Returns frame length, 0 on error. */
int sim_build_m2(const struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz);

/* Parse an M1 or M3 EAPoL-Key frame from a raw 802.11 data frame
 * (addr1 = our MAC, addr3 = bssid). For M1: records ANonce and the AP's
 * descriptor version. For M3: verifies MIC with KCK and extracts the GTK
 * from the wrapped KDE block. Returns 1 = M1 handled, 2 = M3 handled
 * (TK now installed), 0 = not for us / not parseable. */
int sim_handle_eapol(struct sim_client *c, const uint8_t bssid[6],
		     const uint8_t *frame, int len);

/* Build a CCMP-encrypted data frame (802.11, addr1=bssid addr2=client
 * addr3=bssid) carrying an ARP request: who-has <spa> tell <gw>.
 * pn is the per-client packet number; increments on success.
 * Returns frame length, 0 on error. */
int sim_build_arp(struct sim_client *c, const uint8_t bssid[6],
		  const uint8_t gw[4], uint8_t *out, int outsz);

/* Assign client i its identity: MAC = bssid with last 3 bytes replaced by
 * 02:00:i (locally administered), IPv4 = 10.255.100.(100 + i). */
void sim_client_init(struct sim_client *c, const uint8_t bssid[6], int i);

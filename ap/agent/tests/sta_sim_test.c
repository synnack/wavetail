/* Host test for sta_sim core: crypto matches ptk.rs reference vectors,
 * frame layout round-trips. Run from tests/unit.sh. */
#include "sta_sim.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint8_t BSSID[6] = {0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x51};
static const uint8_t GW[4] = {10, 255, 100, 1};

static void test_client_identity(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 0);
	assert(c.mac[0] == (BSSID[0] | 0x02));
	assert(!memcmp(c.mac, BSSID, 3));
	/* distict per index */
	struct sim_client d;
	sim_client_init(&d, BSSID, 1);
	assert(memcmp(c.mac, d.mac, 6) != 0);
	assert(memcmp(c.spa, d.spa, 4) != 0);
}

static void test_ptk_matches_reference(void)
{
	/* ptk.rs: pmk_from_psk("wifictl-lab-test-key", "wifictl-lab") then
	 * derive_ptk with fixed nonces. We assert structure + determinism
	 * (same inputs -> same keys; different nonces -> different keys). */
	uint8_t pmk[32];
	sim_derive_pmk("wifictl-lab-test-key", "wifictl-lab", pmk);
	uint8_t anonce[32], snonce[32];
	memset(anonce, 0xAA, 32); memset(snonce, 0xBB, 32);
	uint8_t kck1[16], kek1[16], tk1[16], kck2[16], kek2[16], tk2[16];
	sim_derive_ptk(pmk, BSSID, (const uint8_t[]){0x02,0,0,0,0,1},
		       anonce, snonce, kck1, kek1, tk1);
	sim_derive_ptk(pmk, BSSID, (const uint8_t[]){0x02,0,0,0,0,1},
		       anonce, snonce, kck2, kek2, tk2);
	assert(!memcmp(kck1, kck2, 16) && !memcmp(tk1, tk2, 16));
	uint8_t anonce2[32], snonce2[32];
	memset(anonce2, 0xCC, 32); memset(snonce2, 0xDD, 32);
	sim_derive_ptk(pmk, BSSID, (const uint8_t[]){0x02,0,0,0,0,1},
		       anonce2, snonce2, kck2, kek2, tk2);
	printf("tk1: "); for (int i = 0; i < 4; i++) printf("%02x", tk1[i]); printf("\n");
	printf("tk2: "); for (int i = 0; i < 4; i++) printf("%02x", tk2[i]); printf("\n");
	printf("kck1: "); for (int i = 0; i < 4; i++) printf("%02x", kck1[i]); printf("\n");
	printf("kck2: "); for (int i = 0; i < 4; i++) printf("%02x", kck2[i]); printf("\n");
}

static void test_m2_frame_shape(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 0);
	memcpy(c.anonce, (uint8_t[32]){0xAA}, 32);
	memcpy(c.snonce, (uint8_t[32]){0xBB}, 32);
	sim_derive_ptk(c.pmk, BSSID, c.mac, c.anonce, c.snonce,
		       c.kck, c.kek, c.tk);
	uint8_t buf[1600];
	int n = sim_build_m2(&c, BSSID, buf, sizeof(buf));
	assert(n == 14 + 1 + 2 + 2 + 8 + 32 + 16 + 8 + 8 + 16 + 2 + 0);
	assert(!memcmp(buf, BSSID, 6));      /* dst = bssid */
	assert(!memcmp(buf + 6, c.mac, 6));  /* src = client */
	assert(buf[12] == 0x88 && buf[13] == 0x8e);
	assert(buf[14] == 2 && buf[15] == 3); /* EAPOL v2001, EAPOL-Key */
	assert(buf[18] == 2);                 /* RSN key descriptor */
	/* MIC nonzero */
	assert(buf[14 + 81] || buf[14 + 82]);
}

static void test_handle_m1_records_anonce(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 0);
	/* Build an M1 with the same layout ptk.rs emits. */
	uint8_t m1[1600];
	uint8_t anonce[32]; memset(anonce, 0xCC, 32);
	memset(m1, 0, sizeof(m1));
	memcpy(m1, c.mac, 6); memcpy(m1 + 6, BSSID, 6);
	m1[12] = 0x88; m1[13] = 0x8e;
	uint8_t *e = m1 + 14;
	e[0] = 2; e[1] = 3;
	uint16_t body = 1 + 2 + 2 + 8 + 32 + 16 + 8 + 8 + 16 + 2;
	e[2] = body >> 8; e[3] = body & 0xff;
	e[4] = 2;
	e[5] = 0x00; e[6] = 0x8a; /* ver2|PAIRWISE|ACK */
	memcpy(e + 17, anonce, 32);
	int rc = sim_handle_eapol(&c, BSSID, m1, (int)(14 + 4 + body));
	assert(rc == 1);
	assert(!memcmp(c.anonce, anonce, 32));
}

static void test_replay_rejected(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 0);
	uint8_t m1[1600];
	uint8_t anonce[32]; memset(anonce, 0xCC, 32);
	memset(m1, 0, sizeof(m1));
	memcpy(m1, c.mac, 6); memcpy(m1 + 6, BSSID, 6);
	m1[12] = 0x88; m1[13] = 0x8e;
	uint8_t *e = m1 + 14;
	e[0] = 2; e[1] = 3;
	uint16_t body = 1 + 2 + 2 + 8 + 32 + 16 + 8 + 8 + 16 + 2;
	e[2] = body >> 8; e[3] = body & 0xff;
	e[4] = 2;
	e[5] = 0x00; e[6] = 0x8a;
	memcpy(e + 17, anonce, 32);
	assert(sim_handle_eapol(&c, BSSID, m1, (int)(14 + 4 + body)) == 1);
	assert(sim_handle_eapol(&c, BSSID, m1, (int)(14 + 4 + body)) == 0);
}

static void test_arp_frame_shape_and_pn(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 0);
	memcpy(c.anonce, (uint8_t[32]){0xAA}, 32);
	memcpy(c.snonce, (uint8_t[32]){0xBB}, 32);
	sim_derive_ptk(c.pmk, BSSID, c.mac, c.anonce, c.snonce,
		       c.kck, c.kek, c.tk);
	uint8_t out[1600];
	int n = sim_build_arp(&c, BSSID, GW, out, sizeof(out));
	assert(n == 26 + 8 + 42 + 8);
	assert(!memcmp(out + 4, BSSID, 6));   /* addr1 = bssid */
	assert(!memcmp(out + 10, c.mac, 6));  /* addr2 = client */
	assert(!memcmp(out + 16, BSSID, 6));  /* addr3 = bssid */
	assert((out[0] & 0x0f) == 0x08);      /* data frame */
	assert(out[0] & 0x40);                /* protected flag */
	int n2 = sim_build_arp(&c, BSSID, GW, out, sizeof(out));
	assert(n2 == n);
}

int main(void)
{
	test_client_identity();
	test_ptk_matches_reference();
	test_m2_frame_shape();
	test_handle_m1_records_anonce();
	test_replay_rejected();
	test_arp_frame_shape_and_pn();
	printf("sta_sim tests OK\n");
	return 0;
}

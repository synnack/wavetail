/* sta_sim tests: verify the crypto and frame handling end-to-end.
 * The test plays the AP (as ptk.rs / hostapd would): build M1/M3, DHCP
 * OFFER/ACK, RA, echo requests — then check the client's replies.
 *
 * Build: cc -Wall -Wextra -Werror -Wno-deprecated-declarations \
 *            -I src -o /tmp/sta_sim_test tests/sta_sim_test.c \
 *            src/sta_sim_core.c -lcrypto
 */
#include "sta_sim.h"

#include <openssl/cmac.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(cond, name) do { \
	if (cond) printf("ok   %s\n", name); \
	else { printf("FAIL %s\n", name); fails++; } \
} while (0)

static const uint8_t BSSID[6] = {0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x51};
#define SSID "wifictl-lab"
#define PASS "wifictl-lab-test-key"

static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}
static void put16be(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put16le(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = v >> 8; }

static int aes_kw_wrap(const uint8_t kek[16], const uint8_t *in, int inlen,
		       uint8_t *out);

/* AES-128 ECB single block + CMAC (RFC 4493), portable across OpenSSL. */
static void aes_ecb_block(const uint8_t key[16], const uint8_t in[16],
			  uint8_t out[16])
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int l = 0;
	if (ctx) {
		EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
		EVP_CIPHER_CTX_set_padding(ctx, 0);
		EVP_EncryptUpdate(ctx, out, &l, in, 16);
		EVP_CIPHER_CTX_free(ctx);
	}
}

static void block_dbl(const uint8_t in[16], uint8_t out[16])
{
	int msb = (in[0] >> 7) & 1;
	for (int i = 0; i < 15; i++)
		out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
	out[15] = (uint8_t)(in[15] << 1);
	if (msb) out[15] ^= 0x87;
}

static void cmac16(const uint8_t kck[16], const uint8_t *msg, int len,
		   uint8_t out[16])
{
	static const uint8_t zero[16] = {0};
	uint8_t l[16], k1[16], k2[16], mlast[16], x[16] = {0};
	aes_ecb_block(kck, zero, l);
	block_dbl(l, k1);
	block_dbl(k1, k2);
	int n = (len + 15) / 16;
	int lastlen = len - (n - 1) * 16;
	memcpy(mlast, msg + (size_t)(n - 1) * 16, (size_t)lastlen);
	if (lastlen == 16) {
		for (int i = 0; i < 16; i++) mlast[i] ^= k1[i];
	} else {
		mlast[lastlen] = 0x80;
		memset(mlast + lastlen + 1, 0, (size_t)(15 - lastlen));
		for (int i = 0; i < 16; i++) mlast[i] ^= k2[i];
	}
	for (int b = 0; b < n - 1; b++) {
		for (int i = 0; i < 16; i++) x[i] ^= msg[(size_t)b * 16 + i];
		aes_ecb_block(kck, x, x);
	}
	for (int i = 0; i < 16; i++) x[i] ^= mlast[i];
	aes_ecb_block(kck, x, out);
}


/* ---- AP-side helpers (mirror ptk.rs build_eapol_key) ---- */
static int build_m1(struct sim_client *c, uint64_t replay,
		    const uint8_t anonce[32], uint8_t *out, int outsz)
{
	if (outsz < 14 + 99) return 0;
	memset(out, 0, (size_t)(14 + 99));
	memcpy(out, c->mac, 6);
	memcpy(out + 6, BSSID, 6);
	out[12] = 0x88; out[13] = 0x8e;
	uint8_t *e = out + 14;
	e[0] = 2; e[1] = 3;
	put16be(e + 2, 95 - 4);
	e[4] = 2;
	uint16_t ki = 0x0002 | 0x0008 | 0x0080;
	put16be(e + 5, ki);
	put16be(e + 7, 16);
	for (int i = 0; i < 8; i++) e[9 + i] = (uint8_t)(replay >> (8 * (7 - i)));
	memcpy(e + 17, anonce, 32);
	return 14 + 99;
}

static int build_m3(struct sim_client *c, uint64_t replay, const uint8_t *gtk,
		    int gtk_len, int mic_algo, uint8_t *out, int outsz)
{
	/* Controller-style (ptk.rs build_eapol_m3): the WHOLE key-data blob
	 * (rsn_ie || gtk_kde, zero-padded to 8) is AES-KW wrapped. */
	uint8_t kd[128];
	int kdlen = 0;
	if (gtk) {
		memcpy(kd + kdlen,
		       "\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04"
		       "\x01\x00\x00\x0f\xac\x02\x00\x00", 22); /* RSN IE */
		kdlen += 22;
		kd[kdlen++] = 0xdd;                       /* GTK KDE */
		kd[kdlen++] = (uint8_t)(4 + 2 + gtk_len);
		kd[kdlen++] = 0x00; kd[kdlen++] = 0x0f;
		kd[kdlen++] = 0xac; kd[kdlen++] = 0x01;
		kd[kdlen++] = 0x00;                       /* key id 0 */
		kd[kdlen++] = 0x00;                       /* reserved */
		memcpy(kd + kdlen, gtk, (size_t)gtk_len);
		kdlen += gtk_len;
		while (kdlen % 8) kd[kdlen++] = 0;        /* AES-KW padding */
		uint8_t wrapped[128];
		int wlen = aes_kw_wrap(c->kek, kd, kdlen, wrapped);
		memcpy(kd, wrapped, (size_t)wlen);
		kdlen = wlen;
	}
	int total = 14 + 99 + kdlen;
	if (total > outsz) return 0;
	memset(out, 0, (size_t)total);
	memcpy(out, c->mac, 6);
	memcpy(out + 6, BSSID, 6);
	out[12] = 0x88; out[13] = 0x8e;
	uint8_t *e = out + 14;
	e[0] = 2; e[1] = 3;
	put16be(e + 2, (uint16_t)(99 + kdlen - 4));
	e[4] = 2;
	uint16_t ki = 0x0002 | 0x0008 | 0x0080 | 0x0100 | 0x0200 | 0x1000;
	put16be(e + 5, ki);
	put16be(e + 7, 16);
	for (int i = 0; i < 8; i++) e[9 + i] = (uint8_t)(replay >> (8 * (7 - i)));
	memcpy(e + 17, c->snonce, 32); /* AP echoes our SNonce in M3 */
	put16be(e + 97, (uint16_t)kdlen);
	if (kdlen) memcpy(e + 99, kd, (size_t)kdlen);
	/* compute into a temp: the HMAC digest is 20 bytes but the MIC
	 * field is 16, and writing it in place corrupts the message */
	{
		uint8_t tmp[32];
		if (mic_algo == SIM_MIC_SHA1) {
			unsigned int l = 0;
			HMAC(EVP_sha1(), c->kck, 16, e, 99 + kdlen, tmp, &l);
		} else {
			cmac16(c->kck, e, 99 + kdlen, tmp);
		}
		memcpy(e + 81, tmp, 16);
	}
	return total;
}

static int aes_kw_wrap(const uint8_t kek[16], const uint8_t *in, int inlen,
		       uint8_t *out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	EVP_EncryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek, NULL);
	EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
	int len = 0;
	EVP_EncryptUpdate(ctx, out, &len, in, inlen);
	EVP_CIPHER_CTX_free(ctx);
	return len;
}

/* verify the MIC of a client-built EAPoL frame */
static int mic_ok(const uint8_t *frame, int len, const uint8_t kck[16],
		  int algo)
{
	uint8_t work[1600], want[16];
	memcpy(work, frame, (size_t)len);
	uint8_t have[16];
	memcpy(have, work + 34 + 81, 16);
	memset(work + 34 + 81, 0, 16);
	if (algo == SIM_MIC_SHA1) {
		uint8_t digest[20];
		unsigned int l = 0;
		HMAC(EVP_sha1(), kck, 16, work + 34, len - 34, digest, &l);
		memcpy(want, digest, 16);
	} else {
		cmac16(kck, work + 34, len - 34, want);
	}
	return memcmp(want, have, 16) == 0;
}

/* wrap an EAPoL/Ethernet frame (ptk.rs style) into a bare 802.11 QoS data
 * frame, as the AP's rawtx would transmit it */
static int wrap_data(const struct sim_client *c, const uint8_t *eth, int elen,
		     uint8_t *out, int outsz)
{
	if (elen < 14 || outsz < 34 + elen - 14) return 0;
	put16le(out, 0x0288); /* QoS data, from-DS, unprotected */
	put16le(out + 2, 0);
	memcpy(out + 4, c->mac, 6);   /* addr1 = client */
	memcpy(out + 10, BSSID, 6);   /* addr2 = bssid */
	memcpy(out + 16, BSSID, 6);   /* addr3 = src */
	put16le(out + 22, 0);         /* SC */
	put16le(out + 24, 0);         /* QoS TID */
	memcpy(out + 26, "\xaa\xaa\x03\x00\x00\x00", 6);
	out[32] = 0x88; out[33] = 0x8e;
	memcpy(out + 34, eth + 14, (size_t)(elen - 14)); /* drop eth hdr */
	return 34 + elen - 14;
}

/* wrap an L3 packet in an AP-shaped protected data frame */
static int ap_data(const struct sim_client *c, const uint8_t *l3, int l3len,
		   uint16_t ethertype, uint8_t *out, int outsz)
{
	return sim_build_ap_data(c, BSSID, BSSID, SIM_SUITE_PSK2, ethertype,
				 l3, l3len, out, outsz);
}

/* ---- tests ---- */
static void test_keys(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 0, SIM_SUITE_PSK2, PASS, SSID, NULL);
	uint8_t pmk2[32];
	sim_derive_pmk(PASS, SSID, pmk2);
	CHECK(memcmp(pmk2, c.pmk, 32) == 0, "pmk derived at init");

	uint8_t kck[16], kek[16], tk[16];
	uint8_t anonce[32] = {1}, snonce[32] = {2};
	sim_derive_ptk(c.pmk, BSSID, c.mac, anonce, snonce, kck, kek, tk);
	CHECK(memcmp(kck, c.pmk, 16) != 0, "ptk differs from pmk");
	uint8_t kck2[16], kek2[16], tk2[16];
	sim_derive_ptk(c.pmk, BSSID, c.mac, anonce, snonce, kck2, kek2, tk2);
	CHECK(memcmp(kck, kck2, 16) == 0 && memcmp(tk, tk2, 16) == 0,
	      "ptk derivation deterministic");

	uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55}, iid[8];
	sim_eui64(mac, iid);
	CHECK(iid[0] == 0x00 && iid[4] == 0xff && iid[5] == 0xfe &&
	      iid[6] == 0x44 && iid[7] == 0x55, "eui-64 conversion");
	uint8_t ll[16];
	sim_linklocal(mac, ll);
	CHECK(ll[0] == 0xfe && ll[1] == 0x80 && memcmp(ll + 8, iid, 8) == 0,
	      "link-local from eui-64");

	/* client MACs: deterministic per BSS, no overlap across BSSes */
	const uint8_t bss_a[6] = {0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x50}; /* phy0 */
	const uint8_t bss_b[6] = {0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x51}; /* phy0 #2 */
	const uint8_t bss_c[6] = {0x6e, 0x63, 0xf8, 0x51, 0xda, 0x40}; /* phy1 */
	struct sim_client ca[8], cb[8], cc[8];
	for (int i = 0; i < 8; i++) {
		sim_client_init(&ca[i], bss_a, i, SIM_SUITE_PSK2, PASS, SSID, NULL);
		sim_client_init(&cb[i], bss_b, i, SIM_SUITE_PSK2, PASS, SSID, NULL);
		sim_client_init(&cc[i], bss_c, i, SIM_SUITE_PSK2, PASS, SSID, NULL);
	}
	int collide = 0;
	for (int i = 0; i < 8; i++)
		for (int j = 0; j < 8; j++)
			if (!memcmp(ca[i].mac, cb[j].mac, 6) ||
			    !memcmp(ca[i].mac, cc[j].mac, 6) ||
			    !memcmp(cb[i].mac, cc[j].mac, 6))
				collide = 1;
	CHECK(!collide, "no MAC overlap across 3 BSSes");
	CHECK(!memcmp(ca[0].mac, "\x02\x51\xd9\x50\x00\x00", 6) &&
	      ca[0].mac[5] == 0, "client mac = 02 || bss[3..5] || i");
	CHECK(memcmp(ca[0].mac, bss_a, 6) != 0, "client mac != bssid");
	/* 256 clients of one BSS stay unique */
	int dup = 0;
	struct sim_client big[SIM_MAX_CLIENTS];
	for (int i = 0; i < SIM_MAX_CLIENTS; i++)
		sim_client_init(&big[i], bss_a, i, SIM_SUITE_PSK2, PASS, SSID, NULL);
	for (int i = 0; i < SIM_MAX_CLIENTS && !dup; i++)
		for (int j = i + 1; j < SIM_MAX_CLIENTS; j++)
			if (!memcmp(big[i].mac, big[j].mac, 6)) { dup = 1; break; }
	CHECK(!dup, "256 clients of one BSS all unique");
}

static void test_mgmt(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 6, SIM_SUITE_PSK2, PASS, SSID, NULL);
	uint8_t out[2400];

	int n = sim_build_auth_req(c.mac, BSSID, 0, out, sizeof(out));
	CHECK(n == 30 && (out[0] | (out[1] << 8)) == 0x00b0, "auth fc");
	CHECK(out[4] == BSSID[0] && out[10] == c.mac[0], "auth addr order");
	CHECK((out[24] | (out[25] << 8)) == 0 && (out[26] | (out[27] << 8)) == 1 &&
	      (out[28] | (out[29] << 8)) == 0, "auth open system seq 1");

	n = sim_build_assoc_req(&c, BSSID, SIM_SUITE_PSK2, SSID, out, sizeof(out));
	CHECK(n > 30, "assoc req builds");
	CHECK((out[0] | (out[1] << 8)) == 0x0000, "assoc fc");
	const uint8_t *rsn = NULL;
	for (int i = 28; i + 2 <= n;) {
		if (out[i] == 0x30) { rsn = out + i; break; }
		i += 2 + out[i + 1];
	}
	CHECK(rsn && rsn[1] == 20, "rsn ie present");
	/* RSN IE: [id][len][ver 2][group 4][cnt 2][pairwise 4]... */
	CHECK(rsn && memcmp(rsn + 4, "\x00\x0f\xac\x04", 4) == 0,
	      "psk2 advertises CCMP-128");
	CHECK(rsn && (rsn[2 + 18] & 0x40) == 0, "psk2 does not set MFPC");

	n = sim_build_assoc_req(&c, BSSID, SIM_SUITE_PSK3, SSID, out, sizeof(out));
	rsn = NULL;
	for (int i = 28; i + 2 <= n;) {
		if (out[i] == 0x30) { rsn = out + i; break; }
		i += 2 + out[i + 1];
	}
	CHECK(rsn && memcmp(rsn + 4, "\x00\x0f\xac\x08", 4) == 0,
	      "psk3 advertises GCMP-128");
	CHECK(rsn && (rsn[2 + 18] & 0x40) != 0, "psk3 sets MFPC");
}

static void test_data_cipher(int suite)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 5, (sim_suite_t)suite, PASS, SSID, NULL);
	uint8_t tk[16];
	for (int i = 0; i < 16; i++) tk[i] = (uint8_t)i;
	memcpy(c.tk, tk, 16);
	uint8_t payload[100], out[2400], plain[1800];
	for (int i = 0; i < (int)sizeof(payload); i++) payload[i] = (uint8_t)i;
	int n = sim_build_data(&c, BSSID, 0x0800, payload, sizeof(payload),
			       out, sizeof(out));
	CHECK(n > 0, "data frame builds");
	CHECK((out[0] | (out[1] << 8)) == 0x4188, "uplink fc = qos|tods|protected");
	int rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain));
	CHECK(rn == (int)sizeof(payload), "round-trip length preserved");
	CHECK(rn > 0 && memcmp(plain, payload, sizeof(payload)) == 0,
	      "round-trip payload preserved");

	memset(plain, 0, sizeof(plain));
	n = sim_build_ap_data(&c, BSSID, BSSID, (sim_suite_t)suite, 0x0800,
			      payload, 40, out, sizeof(out));
	CHECK(n > 0, "ap data frame builds");
	CHECK(memcmp(out + 4, c.mac, 6) == 0, "ap frame addressed to client");
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain));
	CHECK(rn == 40 && memcmp(plain, payload, 40) == 0, "ap frame round-trips");
}

static void test_handshake(int suite)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 3, (sim_suite_t)suite, PASS, SSID, NULL);
	c.mic = SIM_MIC_CMAC;
	uint8_t buf[2400], reply[2400];

	uint8_t anonce[32];
	for (int i = 0; i < 32; i++) anonce[i] = (uint8_t)(i + 1);
	int n = build_m1(&c, 100, anonce, buf, sizeof(buf));
	uint8_t air[2400];
	n = wrap_data(&c, buf, n, air, sizeof(air));
	n = sim_handle_frame(&c, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n > 0, "m1 produces m2");
	CHECK(c.state == SIM_SENT_M2, "state after m1");
	CHECK(be16(reply + 34 + 5) == (0x0002 | 0x0008 | 0x0100),
	      "m2 key_info = ver2|pairwise|mic");
	CHECK(be16(reply + 34 + 15) == 100, "m2 echoes m1 replay counter");
	CHECK(be16(reply + 34 + 7) == 16, "m2 key length 16");
	CHECK(mic_ok(reply, n, c.kck, SIM_MIC_CMAC), "m2 mic verifies (cmac)");

	/* M1 retransmit: same replay counter -> fresh M2, same SNonce */
	uint8_t snonce_before[32];
	memcpy(snonce_before, c.snonce, 32);
	n = build_m1(&c, 100, anonce, buf, sizeof(buf));
	n = wrap_data(&c, buf, n, air, sizeof(air));
	n = sim_handle_frame(&c, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n > 0, "m1 retransmit produces m2");
	CHECK(memcmp(c.snonce, snonce_before, 32) == 0,
	      "m1 retransmit keeps snonce");

	uint8_t gtk[16];
	for (int i = 0; i < 16; i++) gtk[i] = (uint8_t)(0xa0 + i);
	n = build_m3(&c, 101, gtk, 16, SIM_MIC_CMAC, buf, sizeof(buf));
	n = wrap_data(&c, buf, n, air, sizeof(air));
	n = sim_handle_frame(&c, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n > 0, "m3 produces m4");
	CHECK(c.state == SIM_CONNECTED, "state after m3 (tk live)");
	CHECK(be16(reply + 34 + 5) == (0x0002 | 0x0008 | 0x0100 | 0x0200),
	      "m4 key_info = ver2|pairwise|mic|secure");
	CHECK(be16(reply + 34 + 15) == 101, "m4 echoes m3 replay counter");
	CHECK(mic_ok(reply, n, c.kck, SIM_MIC_CMAC), "m4 mic verifies");
	CHECK(c.gtk_len == 16 && memcmp(c.gtk, gtk, 16) == 0,
	      "gtk unwrapped from m3 kde");

	/* controller-flavoured M3 (HMAC-SHA1) also verifies */
	struct sim_client c2;
	sim_client_init(&c2, BSSID, 4, (sim_suite_t)suite, PASS, SSID, NULL);
	c2.mic = SIM_MIC_CMAC;
	int n1 = build_m1(&c2, 100, anonce, buf, sizeof(buf));
	n1 = wrap_data(&c2, buf, n1, air, sizeof(air));
	sim_handle_frame(&c2, BSSID, (sim_suite_t)suite, SSID, PASS,
			 air, n1, reply, sizeof(reply));
	n = build_m3(&c2, 101, NULL, 0, SIM_MIC_SHA1, buf, sizeof(buf));
	n = wrap_data(&c2, buf, n, air, sizeof(air));
	n = sim_handle_frame(&c2, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n > 0, "hmac-sha1 m3 accepted (controller keyed path)");
	CHECK(c2.mic == SIM_MIC_SHA1, "mic algorithm remembered for m4");
	CHECK(mic_ok(reply, n, c2.kck, SIM_MIC_SHA1), "m4 mic verifies (sha1)");

	/* bad MIC is rejected */
	struct sim_client c3;
	sim_client_init(&c3, BSSID, 5, (sim_suite_t)suite, PASS, SSID, NULL);
	c3.mic = SIM_MIC_CMAC;
	n1 = build_m1(&c3, 100, anonce, buf, sizeof(buf));
	n1 = wrap_data(&c3, buf, n1, air, sizeof(air));
	sim_handle_frame(&c3, BSSID, (sim_suite_t)suite, SSID, PASS,
			 air, n1, reply, sizeof(reply));
	n = build_m3(&c3, 101, NULL, 0, SIM_MIC_CMAC, buf, sizeof(buf));
	buf[14 + 81] ^= 0xff; /* corrupt the MIC */
	n = wrap_data(&c3, buf, n, air, sizeof(air));
	n = sim_handle_frame(&c3, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n == 0 && c3.state == SIM_SENT_M2, "m3 with bad mic rejected");
}

/* build a DHCP reply (OFFER/ACK) as the AP would and run it through */
static int send_dhcp_reply(struct sim_client *c, uint8_t msgtype,
			   const uint8_t yiaddr[4], const uint8_t server[4],
			   uint8_t *out, int outsz)
{
	uint8_t l3[512];
	memset(l3, 0, sizeof(l3));
	int olen = 251; /* BOOTP: 240 fixed + magic + options up to 250 */
	uint8_t *d = l3 + 28; /* IPv4(20) + UDP(8) then BOOTP */
	d[0] = 2; /* bootp reply */
	put16be(d + 4, (uint16_t)(c->dhcp_xid >> 16));
	put16be(d + 6, (uint16_t)c->dhcp_xid);
	memcpy(d + 16, yiaddr, 4);
	memcpy(d + 236, "\x63\x82\x53\x63", 4);
	d[240] = 53; d[241] = 1; d[242] = msgtype;
	d[243] = 54; d[244] = 4;
	memcpy(d + 245, server, 4);
	d[249] = 255;
	/* IPv4 + UDP header */
	int iplen = 20 + 8 + olen;
	put16be(l3, 0x4500);
	put16be(l3 + 2, (uint16_t)iplen);
	l3[9] = 17;
	memcpy(l3 + 12, "\x0a\xff\x64\x01", 4);
	memcpy(l3 + 16, "\xff\xff\xff\xff", 4);
	l3[20] = 0; l3[21] = 67;
	l3[22] = 0; l3[23] = 68;
	put16be(l3 + 24, (uint16_t)(8 + olen));
	return ap_data(c, l3, iplen, 0x0800, out, outsz);
}

static void test_dhcp(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 7, SIM_SUITE_PSK2, PASS, SSID, NULL);
	uint8_t tk[16];
	for (int i = 0; i < 16; i++) tk[i] = (uint8_t)(15 - i);
	memcpy(c.tk, tk, 16);
	uint8_t out[2400], reply[2400], plain[1800];

	int n = sim_build_dhcp(&c, 0, BSSID, out, sizeof(out));
	CHECK(n > 0, "dhcp discover builds");
	int rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain));
	CHECK(rn > 260, "discover decrypts");
	CHECK(plain[9] == 17, "discover is udp");
	const uint8_t *d = plain + 28;
	CHECK(d[0] == 1, "bootp op = request");
	CHECK(be32(d + 236) == 0x63825363, "dhcp magic");
	CHECK((be16(d + 10) & 0x8000) != 0, "broadcast flag set");
	CHECK(be32(d + 4) == c.dhcp_xid, "discover xid");
	int opt53 = 0;
	for (int i = 240; i + 2 < rn - 28;) {
		if (d[i] == 255) break;
		if (d[i] == 0) { i++; continue; }
		if (d[i] == 53) { opt53 = d[i + 2]; break; }
		i += 2 + d[i + 1];
	}
	CHECK(opt53 == 1, "discover has msg type 1");

	const uint8_t yiaddr[4] = {10, 255, 100, 77};
	const uint8_t server[4] = {10, 255, 100, 1};
	n = send_dhcp_reply(&c, 2, yiaddr, server, out, sizeof(out));
	CHECK(n > 0, "offer frame builds");
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n > 0, "offer triggers request");
	CHECK(c.got_offer, "offer recorded");
	CHECK(c.spa[0] == 10 && c.spa[3] == 77, "offered address recorded");
	CHECK(c.dhcp_server[0] == 10 && c.dhcp_server[3] == 1,
	      "server id recorded");
	rn = sim_decrypt_data(&c, reply, n, plain, sizeof(plain));
	CHECK(rn > 260, "request decrypts");
	d = plain + 28;
	CHECK(d[0] == 1, "request op");
	CHECK(be32(d + 4) == c.dhcp_xid, "request same xid");
	int found50 = 0, found54 = 0, msg3 = 0;
	for (int i = 240; i + 2 < rn - 28;) {
		if (d[i] == 255) break;
		if (d[i] == 0) { i++; continue; }
		if (d[i] == 53) msg3 = d[i + 2];
		if (d[i] == 50 && d[i + 1] == 4) found50 = 1;
		if (d[i] == 54 && d[i + 1] == 4) found54 = 1;
		i += 2 + d[i + 1];
	}
	CHECK(msg3 == 3, "request msg type");
	CHECK(found50, "request carries option 50 (requested ip)");
	CHECK(found54, "request carries option 54 (server id)");
	for (int i = 240; i + 2 < rn - 28;) {
		if (d[i] == 255) break;
		if (d[i] == 0) { i++; continue; }
		if (d[i] == 50 && d[i + 1] == 4) {
			CHECK(d[i + 2] == 10 && d[i + 5] == 77,
			      "requested ip matches offer");
			break;
		}
		i += 2 + d[i + 1];
	}

	n = send_dhcp_reply(&c, 5, yiaddr, server, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n == 0, "ack produces no reply");
	CHECK(c.state == SIM_DHCP_BOUND, "state after ack");
	CHECK(c.spa[3] == 77, "address bound");
}

static void test_icmp(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 8, SIM_SUITE_PSK2, PASS, SSID, NULL);
	uint8_t tk[16];
	for (int i = 0; i < 16; i++) tk[i] = (uint8_t)((i * 7) & 0xff);
	memcpy(c.tk, tk, 16);
	memcpy(c.spa, "\x0a\xff\x64\x2a", 4);
	uint8_t out[2400], reply[2400], plain[1800];

	/* ICMPv4 echo request to our address */
	uint8_t req[40];
	memset(req, 0, sizeof(req));
	put16be(req, 0x4500);
	put16be(req + 2, 40);
	req[9] = 1; /* icmp */
	memcpy(req + 12, "\x0a\xff\x64\x01", 4);
	memcpy(req + 16, c.spa, 4);
	req[20] = 8; /* echo request */
	req[22] = 0; req[23] = 0x10; req[24] = 0; req[25] = 1;
	for (int i = 0; i < 8; i++) req[28 + i] = (uint8_t)('a' + i);
	int n = ap_data(&c, req, 40, 0x0800, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n > 0, "echo request produces reply");
	int rn = sim_decrypt_data(&c, reply, n, plain, sizeof(plain));
	CHECK(rn == 40, "echo reply length");
	CHECK(plain[20] == 0, "icmp type = echo reply");
	CHECK(plain[12] == 10 && plain[15] == 42, "reply src = our ip");
	CHECK(plain[16] == 10 && plain[19] == 1, "reply dst = pinger");

	/* ICMPv6 echo request to our link-local */
	uint8_t req6[56];
	memset(req6, 0, sizeof(req6));
	req6[0] = 0x60;
	put16be(req6 + 4, 16);
	req6[6] = 58;
	memcpy(req6 + 8, "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", 16);
	memcpy(req6 + 24, c.lladdr, 16);
	req6[40] = 128; /* echo request */
	req6[44] = 0; req6[45] = 1;
	for (int i = 0; i < 8; i++) req6[48 + i] = (uint8_t)('v' + i);
	n = ap_data(&c, req6, 56, 0x86dd, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n > 0, "icmpv6 echo produces reply");
	rn = sim_decrypt_data(&c, reply, n, plain, sizeof(plain));
	CHECK(rn == 56, "icmpv6 reply length");
	CHECK(plain[40] == 129, "icmpv6 type = echo reply");
	CHECK(memcmp(plain + 8, req6 + 24, 16) == 0, "reply src = our ll");
	CHECK(memcmp(plain + 24, req6 + 8, 16) == 0, "reply dst = pinger");

	/* verify the icmpv6 checksum over the pseudo header */
	uint32_t acc = 0;
	for (int i = 0; i + 1 < 16; i += 2) {
		if (i == 2) continue; /* skip the checksum field */
		acc += ((uint32_t)plain[40 + i] << 8) | plain[40 + i + 1];
	}
	for (int i = 0; i < 16; i += 2)
		acc += ((uint32_t)plain[8 + i] << 8) | plain[8 + i + 1];
	for (int i = 0; i < 16; i += 2)
		acc += ((uint32_t)plain[24 + i] << 8) | plain[24 + i + 1];
	acc += 16; acc += 58;
	while (acc >> 16) acc = (acc & 0xffff) + (acc >> 16);
	CHECK((uint16_t)(~acc & 0xffff) ==
	      (uint16_t)((plain[42] << 8) | plain[43]), "icmpv6 checksum valid");
}

static void test_ra(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 9, SIM_SUITE_PSK2, PASS, SSID, NULL);
	uint8_t tk[16];
	for (int i = 0; i < 16; i++) tk[i] = (uint8_t)((i * 3) & 0xff);
	memcpy(c.tk, tk, 16);
	uint8_t out[2400], reply[2400], plain[1800];

	uint8_t ra[96];
	memset(ra, 0, sizeof(ra));
	ra[0] = 0x60;
	put16be(ra + 4, 48); /* icmpv6 len: 16 fixed + 32 PIO */
	ra[6] = 58;
	memcpy(ra + 8, "\xfe\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", 16);
	memcpy(ra + 24, "\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", 16);
	ra[40] = 134; /* RA */
	ra[56] = 3; ra[57] = 4; /* PIO, 32 octets */
	ra[58] = 64; /* prefix length */
	ra[62] = 0x0e; ra[63] = 0x10; /* valid lifetime 3600 */
	memcpy(ra + 72, "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 16);
	int n = ap_data(&c, ra, 88, 0x86dd, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n == 0, "ra produces no reply");
	CHECK(c.ra_prefix_len == 64, "ra prefix length recorded");
	CHECK(c.ra_lifetime == 3600, "ra lifetime recorded");
	CHECK(c.ra_prefix[0] == 0x20 && c.ra_prefix[1] == 0x01,
	      "ra prefix recorded");

	int n1 = sim_build_rs(&c, BSSID, out, sizeof(out));
	CHECK(n1 > 0, "rs builds");
	int rn = sim_decrypt_data(&c, out, n1, plain, sizeof(plain));
	CHECK(rn == 52, "rs payload length");
	CHECK(plain[0] == 0x60 && plain[6] == 58, "rs is icmpv6");
	CHECK(plain[40] == 133, "icmpv6 type = rs");
	CHECK(memcmp(plain + 8, c.lladdr, 16) == 0, "rs from link-local");
}

int main(void)
{
	test_keys();
	test_mgmt();
	test_data_cipher(SIM_SUITE_PSK2);
	test_data_cipher(SIM_SUITE_PSK3);
	test_handshake(SIM_SUITE_PSK2);
	test_handshake(SIM_SUITE_PSK3);
	test_dhcp();
	test_icmp();
	test_ra();
	if (fails) {
		printf("\n%d test(s) FAILED\n", fails);
		return 1;
	}
	printf("\nsta_sim tests OK\n");
	return 0;
}

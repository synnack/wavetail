/* sta_sim tests: verify the crypto and frame handling end-to-end.
 * The test plays the AP (as ptk.rs / hostapd would): build M1/M3, DHCP
 * OFFER/ACK, RA, echo requests — then check the client's replies.
 *
 * Build: cc -std=gnu17 -Wall -Wextra -Werror -pedantic -pedantic-errors -O3 \
 *            -I src -o /tmp/sta_sim_test tests/sta_sim_test.c \
 *            src/sta_sim_core.c -lcrypto
 */
#include "sta_sim.h"
#include "sta_sim_monitor.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;
#define CHECK(cond, name) do { \
	if (cond) printf("ok   %s\n", name); \
	else { printf("FAIL %s\n", name); fails++; } \
} while (0)

static const uint8_t BSSID[6] = {2, 0, 0, 0, 0, 1};
#define SSID "IEEE"
#define PASS "password"

static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}
static void put16be(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put16le(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = v >> 8; }

static uint16_t checksum(const uint8_t *p, int len, uint32_t sum)
{
	for (int i = 0; i < len; i++) sum += (uint32_t)p[i] << ((i & 1) ? 0 : 8);
	while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
	return (uint16_t)~sum;
}

static void sign_icmp6(uint8_t *ip)
{
	int len = be16(ip + 4);
	put16be(ip + 42, 0);
	put16be(ip + 42, checksum(ip + 8, 32 + len, len + 58));
}

static int aes_kw_wrap(const uint8_t kek[16], const uint8_t *in, int inlen,
		       uint8_t *out);

/* AES-128 ECB single block + CMAC (RFC 4493), portable across OpenSSL. */
static void aes_ecb_block(const uint8_t key[16], const uint8_t in[16],
			  uint8_t out[16])
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int l = 0;
	if (!ctx || !EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL) ||
	    !EVP_CIPHER_CTX_set_padding(ctx, 0) || !EVP_EncryptUpdate(ctx, out, &l, in, 16) ||
	    l != 16) abort();
	EVP_CIPHER_CTX_free(ctx);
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
	put16be(e + 2, 95);
	e[4] = 2;
	/* Real M1 (hostapd): ver2 | pairwise | ACK — no MIC */
	uint16_t ki = c->mic | 0x0008 | 0x0080;
	put16be(e + 5, ki);
	put16be(e + 7, 16);
	for (int i = 0; i < 8; i++) e[9 + i] = (uint8_t)(replay >> (8 * (7 - i)));
	memcpy(e + 17, anonce, 32);
	return 14 + 99;
}

static int build_m3_caps(struct sim_client *c, uint64_t replay, const uint8_t *gtk,
			 int gtk_len, int mic_algo, uint8_t *out, int outsz, uint8_t caps)
{
	/* Controller-style (ptk.rs build_eapol_m3): the WHOLE key-data blob
	 * (rsn_ie || gtk_kde, zero-padded to 8) is AES-KW wrapped. */
	uint8_t kd[128];
	int kdlen = 0;
	if (gtk) {
		if (gtk_len < 0 || gtk_len > 16) abort();
		memcpy(kd + kdlen,
		       "\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04"
		       "\x01\x00\x00\x0f\xac\x02\x00\x00", 22); /* RSN IE */
		if (c->use_gcmp) kd[13] = 8;
		if (c->mic == SIM_MIC_CMAC) kd[19] = 6;
		kd[20] = caps;
		kdlen += 22;
		kd[kdlen++] = 0xdd;                       /* GTK KDE */
		kd[kdlen++] = (uint8_t)(4 + 2 + gtk_len);
		kd[kdlen++] = 0x00; kd[kdlen++] = 0x0f;
		kd[kdlen++] = 0xac; kd[kdlen++] = 0x01;
		kd[kdlen++] = 0x01;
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
	/* M3 repeats ANonce and sets Install, including on controller-handshake BSSes. */
	uint16_t ki = 0x13c8 | c->mic;
	put16be(e + 5, ki);
	put16be(e + 7, 16);
	for (int i = 0; i < 8; i++) e[9 + i] = (uint8_t)(replay >> (8 * (7 - i)));
	memcpy(e + 17, c->anonce, 32);
	e[65] = 0x34; e[66] = 0x12; /* nonzero GTK receive sequence counter */
	put16be(e + 97, (uint16_t)kdlen);
	if (kdlen) memcpy(e + 99, kd, (size_t)kdlen);
	/* compute into a temp: the HMAC digest is 20 bytes but the MIC
	 * field is 16, and writing it in place corrupts the message */
	{
		uint8_t tmp[32];
		if (mic_algo == SIM_MIC_SHA1) {
			unsigned int l = 0;
			if (!HMAC(EVP_sha1(), c->kck, 16, e, 99 + kdlen, tmp, &l)) abort();
		} else {
			cmac16(c->kck, e, 99 + kdlen, tmp);
		}
		memcpy(e + 81, tmp, 16);
	}
	return total;
}

static int build_m3(struct sim_client *c, uint64_t replay, const uint8_t *gtk,
		    int gtk_len, int mic_algo, uint8_t *out, int outsz)
{
	return build_m3_caps(c, replay, gtk, gtk_len, mic_algo, out, outsz, 0x80);
}

static int aes_kw_wrap(const uint8_t kek[16], const uint8_t *in, int inlen,
		       uint8_t *out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) abort();
	EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
	int len = 0;
	if (!EVP_EncryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek, NULL) ||
	    !EVP_EncryptUpdate(ctx, out, &len, in, inlen) || len != inlen + 8) abort();
	EVP_CIPHER_CTX_free(ctx);
	return len;
}

/* verify the MIC of a client-built EAPoL frame */
static int mic_ok(const uint8_t *frame, int len, const uint8_t kck[16],
		  int algo)
{
	uint8_t work[1600], want[16];
	if (len < 34 + 99 || len > (int)sizeof(work)) return 0;
	memcpy(work, frame, (size_t)len);
	uint8_t have[16];
	memcpy(have, work + 34 + 81, 16);
	memset(work + 34 + 81, 0, 16);
	if (algo == SIM_MIC_SHA1) {
		uint8_t digest[20];
		unsigned int l = 0;
		if (!HMAC(EVP_sha1(), kck, 16, work + 34, len - 34, digest, &l)) return 0;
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
static void test_wire_vectors(void)
{
	/* Independently computed with Python hashlib/hmac and Node's AEAD
	 * API. The MACs end in 1 (AP), 2 (STA); nonces are bytes 0..63. */
	struct sim_client c = {.mac = {2,0,0,0,0,2}, .replay = 1, .mic = SIM_MIC_SHA1};
	for (int i = 0; i < 32; i++) {
		c.anonce[i] = (uint8_t)i;
		c.snonce[i] = (uint8_t)(32 + i);
	}
	sim_derive_pmk(PASS, SSID, c.pmk);
	sim_derive_ptk(c.mic, c.pmk, BSSID, c.mac, c.anonce, c.snonce, c.kck, c.kek, c.tk);
	CHECK(!memcmp(c.kck, "\xdd\xbd\x69\x93\xdd\xce\xf2\xe5\x5f\x87\xa6\x20\xa1\x90\xea\x20", 16) &&
	      !memcmp(c.kek, "\xf5\xcc\x99\x9d\x44\xa9\x95\x9e\xe8\x83\xd5\xbd\xf5\xe1\x79\x8e", 16) &&
	      !memcmp(c.tk, "\x74\x95\xc0\xaa\x22\x58\x82\x88\xf3\xb7\x58\xfb\x43\x18\xd0\x0a", 16),
	      "WPA2-PSK key derivation known answer");
	uint8_t frame[256];
	int n = sim_build_m2(&c, BSSID, frame, sizeof(frame));
	CHECK(n == 135 && !memcmp(frame + 14 + 81,
	      "\x2b\x9b\xb9\xfb\xad\xe2\xa1\x64\x72\x34\xfd\x41\x94\x64\x0c\x4f", 16),
	      "M2 known MIC covers 802.1X length and association RSNE");
	CHECK(sim_derive_ptk(SIM_MIC_CMAC, c.pmk, BSSID, c.mac, c.anonce, c.snonce, c.kck, c.kek, c.tk) &&
	      !memcmp(c.kck, "\x8f\x3c\xeb\x72\x38\xb2\x05\x96\x51\x11\x7f\x9c\x8e\xf2\xc8\x34", 16) &&
	      !memcmp(c.tk, "\x27\x34\x46\xf7\x47\x40\x11\x21\xfe\xb6\x86\x0c\x81\x74\xa9\xf9", 16),
	      "PSK-SHA256 KDF-384 known answer");
	/* PN=1, QoS TID 0, broadcast DA, AAD begins 88 41 (wire order). */
	for (int i = 0; i < 16; i++) c.tk[i] = (uint8_t)i;
	n = sim_build_data(&c, BSSID, 0x0800, c.tk, 16, frame, sizeof(frame));
	CHECK(n == 66 && !memcmp(frame + 34,
	      "\x65\x96\x2d\xd7\xa4\x28\x74\xae\xee\x65\x83\xb6\xa2\x28\x48\x72"
	      "\xd0\x86\x6d\xea\xc0\xd4\x36\xba\x72\xc5\xa1\xca\xfe\xea\xdb\xd3", 32),
	      "CCMP-128 MPDU known answer");
	CHECK(!sim_build_data(&c, BSSID, 0x0800, c.tk, 16, frame, 65),
	      "output must fit cipher header and tag");
	c.pn = 0;
	c.use_gcmp = 1;
	n = sim_build_data(&c, BSSID, 0x0800, c.tk, 16, frame, sizeof(frame));
	CHECK(n == 74 && !memcmp(frame + 34,
	      "\x69\x88\x67\xa4\x74\xc7\x2d\x30\x17\x5d\xdf\xcf\x30\x04\x7e\x81"
	      "\x84\x51\x23\xfa\x1e\x8e\x9b\x2c\x70\x5a\xe3\x35\xb9\xe5\x43\x14"
	      "\xcf\x6e\x7f\x5d\xe5\x78\xad\x36", 40), "GCMP-128 MPDU known answer");
}

static void test_keys(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 0, SIM_SUITE_PSK2, PASS, SSID, NULL);
	uint8_t pmk2[32];
	sim_derive_pmk(PASS, SSID, pmk2);
	CHECK(memcmp(pmk2, c.pmk, 32) == 0, "pmk derived at init");

	uint8_t kck[16], kek[16], tk[16];
	uint8_t anonce[32] = {1}, snonce[32] = {2};
	sim_derive_ptk(c.mic, c.pmk, BSSID, c.mac, anonce, snonce, kck, kek, tk);
	CHECK(memcmp(kck, c.pmk, 16) != 0, "ptk differs from pmk");
	uint8_t kck2[16], kek2[16], tk2[16];
	sim_derive_ptk(c.mic, c.pmk, BSSID, c.mac, anonce, snonce, kck2, kek2, tk2);
	CHECK(memcmp(kck, kck2, 16) == 0 && memcmp(tk, tk2, 16) == 0,
	      "ptk derivation deterministic");

	uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55}, iid[8];
	sim_eui64(mac, iid);
	CHECK(!memcmp(iid, "\x00\x11\x22\xff\xfe\x33\x44\x55", 8), "eui-64 conversion");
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
	CHECK(!dup, "SIM_MAX_CLIENTS clients of one BSS all unique");
	CHECK(big[255].mac[4] == 0 && big[255].mac[5] == 255, "16-bit MAC suffix in network order");
	CHECK(sim_client_init(&c, BSSID, 0, SIM_SUITE_PSK2, PASS, SSID, BSSID) &&
	      c.mac[5] == 2, "MAC range skips the AP");
	const uint8_t end[6] = {2,3,4,5,255,255};
	int seen_even[2048] = {0};
	for (int i = 0; i < SIM_MAX_CLIENTS; i++) {
		int sfx = sim_mac_suffix_even(i);
		CHECK(sfx >= 0 && sfx < 2048 && !seen_even[sfx],
		      "even-parity suffix unique and bounded");
		seen_even[sfx] = 1;
		CHECK(((sfx >> 8) & 1) == 0 && (sfx & 1) == 0,
		      "even-parity suffix keeps both byte LSBs clear");
	}
	CHECK(sim_mac_suffix_even(0) == 0 && sim_mac_suffix_even(127) == 254 &&
	      sim_mac_suffix_even(128) == 512 && sim_mac_suffix_even(255) == 766 &&
	      sim_mac_suffix_even(256) == 1024 && sim_mac_suffix_even(511) == 1790,
	      "even-parity suffix crosses 0x100 without flipping parity");
	CHECK(!sim_client_init_pmk(&c, BSSID, 1, SIM_SUITE_PSK2, pmk2, end),
	      "MAC range cannot wrap across prefixes");
	const uint8_t after[6] = {2,0,0,0,0,3};
	CHECK(sim_client_init_pmk(&c, BSSID, 0, SIM_SUITE_PSK2, pmk2, after) &&
	      !memcmp(c.mac, after, 6), "preserve explicit starting MAC after the BSSID");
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
	CHECK(rsn && (rsn[2 + 18] & 0x80) == 0, "psk2 does not set MFPC");

	n = sim_build_assoc_req(&c, BSSID, SIM_SUITE_PSK3, SSID, out, sizeof(out));
	rsn = NULL;
	for (int i = 28; i + 2 <= n;) {
		if (out[i] == 0x30) { rsn = out + i; break; }
		i += 2 + out[i + 1];
	}
	CHECK(rsn && !memcmp(rsn + 4, "\x00\x0f\xac\x04", 4) &&
	      !memcmp(rsn + 10, "\x00\x0f\xac\x08", 4), "psk3 pairwise GCMP, group CCMP");
	CHECK(rsn && !(rsn[20] & 0xc0), "GCMP does not claim unsupported PMF");
	c.mic = SIM_MIC_CMAC;
	n = sim_build_assoc_req(&c, BSSID, SIM_SUITE_PSK2, SSID, out, sizeof(out));
	CHECK(n > 60 && rsn && rsn[19] == 6 && !(rsn[20] & 0xc0), "PSK-SHA256 does not claim PMF");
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
	int rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(rn == (int)sizeof(payload), "round-trip length preserved");
	CHECK(rn > 0 && memcmp(plain, payload, sizeof(payload)) == 0,
	      "round-trip payload preserved");

	memset(plain, 0, sizeof(plain));
	n = sim_build_ap_data(&c, BSSID, BSSID, (sim_suite_t)suite, 0x0800,
			      payload, 40, out, sizeof(out));
	CHECK(n > 0, "ap data frame builds");
	CHECK(memcmp(out + 4, c.mac, 6) == 0, "ap frame addressed to client");
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(rn == 40 && memcmp(plain, payload, 40) == 0, "ap frame round-trips");
}

static void test_handshake(int suite)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 3, (sim_suite_t)suite, PASS, SSID, NULL);
	c.state = SIM_WAIT_M1;
	uint8_t buf[2400], reply[2400];

	uint8_t anonce[32];
	for (int i = 0; i < 32; i++) anonce[i] = (uint8_t)(i + 1);
	int n = build_m1(&c, 100, anonce, buf, sizeof(buf));
	uint8_t air[2400];
	n = wrap_data(&c, buf, n, air, sizeof(air));
	air[10] ^= 4;
	CHECK(!sim_handle_frame(&c, BSSID, suite, SSID, PASS, air, n, reply, sizeof(reply)) &&
	      c.state == SIM_WAIT_M1, "reject M1 from a different BSS");
	air[10] ^= 4;
	air[37]--;
	CHECK(!sim_handle_frame(&c, BSSID, suite, SSID, PASS, air, n, reply, sizeof(reply)) &&
	      c.state == SIM_WAIT_M1, "reject inconsistent EAPOL length");
	air[37]++;
	/* Non-WMM APs send M1 as ordinary data with no QoS control. */
	air[0] = 8;
	memmove(air + 24, air + 26, (size_t)n - 26);
	n -= 2;
	n = sim_handle_frame(&c, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n > 0, "m1 produces m2");
	CHECK(c.state == SIM_SENT_M2, "state after m1");
	CHECK(!memcmp(c.tk, (uint8_t[16]){0}, 16), "TK remains uninstalled until authenticated M3");
	CHECK((reply[0] | (reply[1] << 8)) == 0x0188,
	      "m2 is QoS data to-DS (a1=bssid, a2=sta)");
	CHECK(memcmp(reply + 4, BSSID, 6) == 0 && memcmp(reply + 10, c.mac, 6) == 0,
	      "m2 addr1=bssid addr2=client");
	CHECK(be16(reply + 34 + 5) == (0x0002 | 0x0008 | 0x0100),
	      "m2 key_info = ver2|pairwise|mic");
	CHECK(be16(reply + 34 + 15) == 100, "m2 echoes m1 replay counter");
	CHECK(n == 155 && be16(reply + 36) == 117 && be16(reply + 34 + 97) == 22,
	      "hostapd classifies M2 by nonempty key data, lengths include full RSNE");
	uint8_t assoc[256];
	int alen = sim_build_assoc_req(&c, BSSID, suite, SSID, assoc, sizeof(assoc));
	int pos = 28;
	while (pos + 2 <= alen && assoc[pos] != 48) pos += 2 + assoc[pos + 1];
	CHECK(pos + 22 <= alen && n == 155 && !memcmp(assoc + pos, reply + 133, 22),
	      "m2 repeats exact association RSNE");
	CHECK(be16(reply + 34 + 7) == 0, "m2 key length zero");
	CHECK(mic_ok(reply, n, c.kck, SIM_MIC_SHA1), "m2 mic verifies (sha1)");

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
	n = build_m3_caps(&c, 101, gtk, 16, SIM_MIC_SHA1, buf, sizeof(buf), 0xc0);
	n = wrap_data(&c, buf, n, air, sizeof(air));
	CHECK(!sim_handle_frame(&c, BSSID, suite, SSID, PASS, air, n, reply, sizeof(reply)) &&
	      c.state == SIM_SENT_M2 && !c.gtk_len, "reject mandatory PMF");
	uint8_t pending[16];
	memcpy(pending, c.pending_tk, 16);
	n = build_m3(&c, 101, gtk, 16, SIM_MIC_SHA1, buf, sizeof(buf));
	n = wrap_data(&c, buf, n, air, sizeof(air));
	n = sim_handle_frame(&c, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n > 0, "m3 produces m4");
	CHECK(c.state == SIM_CONNECTED, "state after m3 (tk live)");
	CHECK(!memcmp(c.tk, pending, 16) && !memcmp(c.pending_tk, (uint8_t[16]){0}, 16),
	      "optional PMF permits authenticated key installation");
	CHECK(c.rx_pn[1][0] == 0x1234 && c.rx_pn[1][15] == 0x1234 && !c.rx_pn[0][0],
	      "seed only group replay counters from M3 Key RSC");
	CHECK(be16(reply + 34 + 5) == (0x0002 | 0x0008 | 0x0100 | 0x0200),
	      "m4 key_info = ver2|pairwise|mic|secure");
	CHECK(be16(reply + 34 + 15) == 101, "m4 echoes m3 replay counter");
	CHECK(n == 133 && !be16(reply + 34 + 7) && !be16(reply + 34 + 97) &&
	      !memcmp(reply + 34 + 17, (uint8_t[32]){0}, 32), "m4 has no nonce, key length or key data");
	CHECK(mic_ok(reply, n, c.kck, SIM_MIC_SHA1), "m4 mic verifies (sha1)");
	CHECK(c.gtk_len == 16 && c.gtk_id == 1 && memcmp(c.gtk, gtk, 16) == 0,
	      "gtk unwrapped from m3 kde");
	c.pn = 9;
	c.rx_pn[1][0]++;
	c.state = SIM_DHCP_BOUND;
	CHECK(sim_handle_frame(&c, BSSID, suite, SSID, PASS, air, 34 + 155, reply, sizeof(reply)) &&
	      c.pn == 9 && c.rx_pn[1][0] == 0x1235 && c.state == SIM_DHCP_BOUND,
	      "M3 retry resends M4 without resetting replay or DHCP state");

	/* Descriptor 3 is selected by the configured PSK-SHA256 AKM. */
	struct sim_client c2;
	sim_client_init(&c2, BSSID, 4, (sim_suite_t)suite, PASS, SSID, NULL);
	c2.mic = SIM_MIC_CMAC;
	c2.state = SIM_WAIT_M1;
	int n1 = build_m1(&c2, 100, anonce, buf, sizeof(buf));
	n1 = wrap_data(&c2, buf, n1, air, sizeof(air));
	sim_handle_frame(&c2, BSSID, (sim_suite_t)suite, SSID, PASS,
			 air, n1, reply, sizeof(reply));
	n = build_m3(&c2, 101, gtk, 16, SIM_MIC_CMAC, buf, sizeof(buf));
	n = wrap_data(&c2, buf, n, air, sizeof(air));
	n = sim_handle_frame(&c2, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n == 133 && be16(reply + 39) == 0x030b, "descriptor v3 M3 accepted");
	CHECK(n > 0 && mic_ok(reply, n, c2.kck, SIM_MIC_CMAC), "m4 mic verifies (cmac)");

	/* bad MIC is rejected */
	struct sim_client c3;
	sim_client_init(&c3, BSSID, 5, (sim_suite_t)suite, PASS, SSID, NULL);
	c3.mic = SIM_MIC_SHA1;
	c3.state = SIM_WAIT_M1;
	n1 = build_m1(&c3, 100, anonce, buf, sizeof(buf));
	n1 = wrap_data(&c3, buf, n1, air, sizeof(air));
	sim_handle_frame(&c3, BSSID, (sim_suite_t)suite, SSID, PASS,
			 air, n1, reply, sizeof(reply));
	n = build_m3(&c3, 100, gtk, 16, SIM_MIC_SHA1, buf, sizeof(buf));
	n = wrap_data(&c3, buf, n, air, sizeof(air));
	CHECK(!sim_handle_frame(&c3, BSSID, suite, SSID, PASS, air, n, reply, sizeof(reply)) &&
	      c3.state == SIM_SENT_M2, "M3 must advance M1 replay counter");
	n = build_m3(&c3, 101, gtk, 16, SIM_MIC_CMAC, buf, sizeof(buf));
	n = wrap_data(&c3, buf, n, air, sizeof(air));
	CHECK(!sim_handle_frame(&c3, BSSID, suite, SSID, PASS, air, n, reply, sizeof(reply)) &&
	      c3.mic == SIM_MIC_SHA1, "reject MIC under unnegotiated algorithm");
	c3.anonce[1] ^= 1;
	n = build_m3(&c3, 101, gtk, 16, SIM_MIC_SHA1, buf, sizeof(buf));
	c3.anonce[1] ^= 1;
	n = wrap_data(&c3, buf, n, air, sizeof(air));
	CHECK(!sim_handle_frame(&c3, BSSID, suite, SSID, PASS, air, n, reply, sizeof(reply)) &&
	      !c3.sent_m4, "reject M3 with mismatched ANonce");
	n = build_m3(&c3, 101, gtk, 8, SIM_MIC_SHA1, buf, sizeof(buf));
	n = wrap_data(&c3, buf, n, air, sizeof(air));
	CHECK(!sim_handle_frame(&c3, BSSID, suite, SSID, PASS, air, n, reply, sizeof(reply)) &&
	      !c3.gtk_len, "reject wrong GTK length even with valid MIC");
	n = build_m3(&c3, 101, gtk, 16, SIM_MIC_SHA1, buf, sizeof(buf));
	buf[14 + 81] ^= 0xff; /* corrupt the MIC */
	n = wrap_data(&c3, buf, n, air, sizeof(air));
	n = sim_handle_frame(&c3, BSSID, (sim_suite_t)suite, SSID, PASS,
			     air, n, reply, sizeof(reply));
	CHECK(n == 0 && c3.state == SIM_SENT_M2, "m3 with bad mic rejected");
}

/* build a DHCP reply (OFFER/ACK) as the AP would and run it through */
/* build the raw [IP|UDP|BOOTP] L3 for a DHCP reply; returns its length */
static int build_dhcp_l3(struct sim_client *c, uint8_t msgtype,
			 const uint8_t yiaddr[4], const uint8_t server[4],
			 uint8_t *l3, int lsz)
{
	memset(l3, 0, (size_t)lsz);
	int olen = 256;
	if (lsz < 28 + olen) abort();
	uint8_t *d = l3 + 28;
	d[0] = 2; /* bootp reply */
	d[1] = 1; d[2] = 6;
	put16be(d + 4, (uint16_t)(c->dhcp_xid >> 16));
	put16be(d + 6, (uint16_t)c->dhcp_xid);
	memcpy(d + 16, yiaddr, 4);
	memcpy(d + 28, c->mac, 6); /* chaddr */
	memcpy(d + 236, "\x63\x82\x53\x63", 4);
	d[240] = 53; d[241] = 1; d[242] = msgtype;
	d[243] = 54; d[244] = 4;
	memcpy(d + 245, server, 4);
	d[249] = 51; d[250] = 4; d[254] = 120; /* two-minute lease */
	d[255] = 255;
	int iplen = 20 + 8 + olen;
	put16be(l3, 0x4500);
	put16be(l3 + 2, (uint16_t)iplen);
	l3[9] = 17;
	memcpy(l3 + 12, "\x0a\xff\x64\x01", 4);
	memcpy(l3 + 16, "\xff\xff\xff\xff", 4);
	l3[20] = 0; l3[21] = 67;
	l3[22] = 0; l3[23] = 68;
	put16be(l3 + 24, (uint16_t)(8 + olen));
	put16be(l3 + 10, checksum(l3, 20, 0));
	return iplen;
}

static int send_dhcp_reply(struct sim_client *c, uint8_t msgtype,
			   const uint8_t yiaddr[4], const uint8_t server[4],
			   uint8_t *out, int outsz)
{
	uint8_t l3[512];
	int iplen = build_dhcp_l3(c, msgtype, yiaddr, server, l3,
				  (int)sizeof(l3));
	return ap_data(c, l3, iplen, 0x0800, out, outsz);
}

static void test_dhcp(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 7, SIM_SUITE_PSK2, PASS, SSID, NULL);
	c.state = SIM_CONNECTED;
	uint8_t tk[16];
	for (int i = 0; i < 16; i++) tk[i] = (uint8_t)(15 - i);
	memcpy(c.tk, tk, 16);
	uint8_t out[2400], reply[2400], plain[1800];

	c.ll_ready = 1;
	int n = sim_client_tick(&c, BSSID, SSID, 10, out, sizeof(out));
	CHECK(n > 0 && c.sent_rs && !c.sent_discover, "RS starts independently of DHCP");
	n = sim_client_tick(&c, BSSID, SSID, 30, out, sizeof(out));
	CHECK(n > 0, "dhcp discover builds");
	int rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(rn > 260, "discover decrypts");
	CHECK(plain[9] == 17, "discover is udp");
	CHECK(!checksum(plain, 20, 0) && !be16(plain + 6), "discover checksum and fragmentation");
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
	c.dhcp_xid++;
	CHECK(!sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
				out, n, reply, sizeof(reply)) && !c.got_offer, "ignore stale DHCP XID");
	c.dhcp_xid--;
	c.pn++;
	n = send_dhcp_reply(&c, 2, yiaddr, server, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n > 0, "offer triggers request");
	CHECK(c.got_offer, "offer recorded");
	CHECK(c.spa[0] == 10 && c.spa[3] == 77, "offered address recorded");
	CHECK(c.dhcp_server[0] == 10 && c.dhcp_server[3] == 1,
	      "server id recorded");
	rn = sim_decrypt_data(&c, reply, n, plain, sizeof(plain), NULL);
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
	CHECK(!sim_client_tick(&c, BSSID, SSID, 50, out, sizeof(out)), "no duplicate request on next tick");
	CHECK(sim_client_tick(&c, BSSID, SSID, 3030, out, sizeof(out)) > 0 &&
	      c.retries == 1, "retry request if ACK lost");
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
	CHECK(c.renew_at == 63030 && c.rebind_at == 108030 && c.lease_until == 123030,
	      "monotonic DHCP lease deadlines");
	n = sim_client_tick(&c, BSSID, SSID, 3050, out, sizeof(out));
	uint16_t eth;
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), &eth);
	CHECK(rn == 28 && eth == 0x0806 && !memcmp(plain + 14, yiaddr, 4) &&
	      !memcmp(plain + 24, yiaddr, 4), "announce ACKed address to bridge");
	c.next_rs = 1000000;
	n = sim_client_tick(&c, BSSID, SSID, 63030, out, sizeof(out));
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(c.renewing && rn == 328 && !memcmp(plain + 12, yiaddr, 4) &&
	      !memcmp(plain + 16, server, 4) && !memcmp(plain + 40, yiaddr, 4) &&
	      !memcmp(out + 16, BSSID, 6), "T1 unicast renewal includes ciaddr");
	struct sim_client nak = c;
	n = send_dhcp_reply(&nak, 6, (uint8_t[4]){0}, server, out, sizeof(out));
	sim_handle_frame(&nak, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n, reply, sizeof(reply));
	CHECK(nak.state == SIM_CONNECTED && !nak.spa[0] && !nak.sent_discover, "NAK retires lease");
	n = sim_client_tick(&c, BSSID, SSID, 108030, out, sizeof(out));
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(rn == 328 && be32(plain + 16) == UINT32_MAX && be32(out + 16) == UINT32_MAX,
	      "T2 broadcast rebinding");
	n = sim_client_tick(&c, BSSID, SSID, 123030, out, sizeof(out));
	CHECK(n && c.state == SIM_CONNECTED && !c.spa[0] && c.sent_discover && !c.got_offer,
	      "expiry retires address and restarts DHCP");

	/* broadcast OFFER (a1 = ff:ff:ff:ff:ff:ff, GTK-encrypted): what real
	 * servers send; the client must pick it up via chaddr */
	struct sim_client cb;
	sim_client_init(&cb, BSSID, 21, SIM_SUITE_PSK2, PASS, SSID, NULL);
	cb.state = SIM_CONNECTED;
	cb.sent_discover = 1;
	memcpy(cb.tk, tk, 16);
	memcpy(cb.gtk, tk, 16);
	cb.gtk[0] ^= 1;
	cb.gtk_id = 1;
	cb.gtk_len = 16;
	static const uint8_t bcast6[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	uint8_t l3b[512];
	int iplen = build_dhcp_l3(&cb, 2, yiaddr, server, l3b,
				  (int)sizeof(l3b));
	CHECK(iplen > 260, "dhcp l3 builds");
	n = sim_build_ap_data_to(&cb, BSSID, bcast6, BSSID, SIM_SUITE_PSK2,
				 0x0800, l3b, iplen, out, sizeof(out));
	CHECK(n > 0, "broadcast offer builds");
	CHECK(memcmp(out + 4, bcast6, 6) == 0, "offer a1 is broadcast");
	n = sim_handle_frame(&cb, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n > 0, "broadcast offer triggers request");
	CHECK(cb.got_offer, "broadcast offer recorded");
	CHECK(cb.spa[0] == 10 && cb.spa[3] == 77, "broadcast offer address");
}

static void test_icmp(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 8, SIM_SUITE_PSK2, PASS, SSID, NULL);
	c.state = SIM_DHCP_BOUND;
	c.ll_ready = 1;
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
	req[25] = 1;
	for (int i = 0; i < 8; i++) req[28 + i] = (uint8_t)('a' + i);
	put16be(req + 10, checksum(req, 20, 0));
	put16be(req + 22, checksum(req + 20, 20, 0));
	int n = ap_data(&c, req, 40, 0x0800, out, sizeof(out));
	int request_len = n;
	if (n < 1) abort();
	out[n-1] ^= 1;
	CHECK(!sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n, reply,
				sizeof(reply)) && !c.rx_pn[0][0], "invalid tag does not advance replay counter");
	out[n-1] ^= 1;
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n > 0, "echo request produces reply");
	int rn = sim_decrypt_data(&c, reply, n, plain, sizeof(plain), NULL);
	CHECK(rn == 40, "echo reply length");
	CHECK(plain[20] == 0, "icmp type = echo reply");
	CHECK(plain[12] == 10 && plain[15] == 42, "reply src = our ip");
	CHECK(plain[16] == 10 && plain[19] == 1, "reply dst = pinger");
	CHECK(!checksum(plain, 20, 0) && !checksum(plain + 20, 20, 0), "IPv4 and echo checksums");
	CHECK(!sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, out,
				request_len, reply, sizeof(reply)), "drop replayed protected data");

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
	sign_icmp6(req6);
	n = ap_data(&c, req6, 56, 0x86dd, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n > 0, "icmpv6 echo produces reply");
	rn = sim_decrypt_data(&c, reply, n, plain, sizeof(plain), NULL);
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
	req6[39] ^= 1;
	sign_icmp6(req6);
	n = ap_data(&c, req6, sizeof(req6), 0x86dd, out, sizeof(out));
	CHECK(!sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n,
				reply, sizeof(reply)), "ignore IPv6 echo for a different IID");

	uint8_t arp[28] = {0,1,8,0,6,4,0,1};
	memcpy(arp + 8, BSSID, 6);
	memcpy(arp + 14, req + 12, 4);
	memcpy(arp + 24, c.spa, 4);
	c.pn++;
	n = ap_data(&c, arp, sizeof(arp), 0x0806, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n, reply, sizeof(reply));
	uint16_t eth = 0;
	rn = sim_decrypt_data(&c, reply, n, plain, sizeof(plain), &eth);
	CHECK(rn == 28 && eth == 0x0806 && be16(plain + 6) == 2 &&
	      !memcmp(plain + 8, c.mac, 6) && !memcmp(plain + 14, c.spa, 4) &&
	      !memcmp(reply + 16, BSSID, 6), "ARP reply for bound address goes to requester");
}

static void test_ra(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 9, SIM_SUITE_PSK2, PASS, SSID, NULL);
	c.state = SIM_CONNECTED;
	uint8_t tk[16];
	for (int i = 0; i < 16; i++) tk[i] = (uint8_t)((i * 3) & 0xff);
	memcpy(c.tk, tk, 16);
	uint8_t out[2400], reply[2400], plain[1800];

	int n = sim_client_tick(&c, BSSID, SSID, 1, out, sizeof(out));
	int rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(rn == 64 && plain[40] == 135 && !memcmp(plain + 48, c.lladdr, 16) &&
	      !c.ll_ready && !c.sent_rs, "link-local DAD precedes router solicitation");
	struct sim_client failed = c;
	sim_client_tx_failed(&failed);
	CHECK(failed.state == SIM_IDLE && !failed.dad_until && !failed.ll_ready &&
	      !sim_client_tick(&failed, BSSID, SSID, 1000, out, sizeof(out)),
	      "failed transmission cancels tentative state and backs off");
	n = sim_client_tick(&c, BSSID, SSID, 1001, out, sizeof(out));
	CHECK(n && c.ll_ready && c.sent_rs && !c.sent_discover, "link-local DAD completes independently");
	c.next_rs = 0;
	c.sent_rs = 3;
	n = sim_client_tick(&c, BSSID, SSID, 2000, out, sizeof(out));
	CHECK(n && c.sent_rs == 4, "router solicitation retries after three attempts");
	uint8_t ra[120];
	memset(ra, 0, sizeof(ra));
	ra[0] = 0x60;
	put16be(ra + 4, 48); /* icmpv6 len: 16 fixed + 32 PIO */
	ra[6] = 58;
	ra[7] = 255;
	memcpy(ra + 8, "\xfe\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", 16);
	memcpy(ra + 24, "\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", 16);
	ra[40] = 134; /* RA */
	ra[46] = 0x07; ra[47] = 0x08; /* router lifetime */
	ra[56] = 3; ra[57] = 4; /* PIO, 32 octets */
	ra[58] = 64; /* prefix length */
	ra[59] = 0x40; /* autonomous */
	ra[62] = 0x0e; ra[63] = 0x10; /* valid lifetime 3600 */
	memcpy(ra + 72, "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 16);
	ra[39] = 2;
	sign_icmp6(ra);
	n = ap_data(&c, ra, 88, 0x86dd, out, sizeof(out));
	sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n, reply, sizeof(reply));
	CHECK(!c.ra_prefix_len, "ignore RA to unrelated destination");
	ra[39] = 1;
	put16be(ra + 4, 56);
	sign_icmp6(ra);
	c.pn++;
	n = ap_data(&c, ra, 96, 0x86dd, out, sizeof(out));
	sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n, reply, sizeof(reply));
	CHECK(!c.ra_prefix_len, "ignore complete RA with malformed trailing option");
	put16be(ra + 4, 48);
	sign_icmp6(ra);
	c.pn++;
	n = ap_data(&c, ra, 88, 0x86dd, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     out, n, reply, sizeof(reply));
	CHECK(n == 0, "ra produces no reply");
	CHECK(c.ra_prefix_len == 64, "ra prefix length recorded");
	CHECK(c.ra_lifetime == 3600, "ra lifetime recorded");
	CHECK(c.ra_prefix[0] == 0x20 && c.ra_prefix[1] == 0x01,
	      "ra prefix recorded");

	int n1 = sim_build_rs(&c, BSSID, out, sizeof(out));
	CHECK(n1 > 0, "rs builds");
	rn = sim_decrypt_data(&c, out, n1, plain, sizeof(plain), NULL);
	CHECK(rn == 56 && be16(plain + 4) == 16 && !checksum(plain + 8, 48, 16 + 58),
	      "RS length and checksum");
	CHECK(plain[0] == 0x60 && plain[6] == 58, "rs is icmpv6");
	CHECK(plain[40] == 133, "icmpv6 type = rs");
	CHECK(memcmp(plain + 8, c.lladdr, 16) == 0, "rs from link-local");
	CHECK(plain[24] == 0xff && plain[25] == 2 && plain[39] == 2 &&
	      plain[48] == 1 && plain[49] == 1 && !memcmp(plain + 50, c.mac, 6),
	      "RS all-routers destination and SLLA option");
	n = sim_client_tick(&c, BSSID, SSID, 1021, out, sizeof(out));
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(rn == 64 && plain[40] == 135 && !memcmp(plain + 8, (uint8_t[16]){0}, 16) &&
	      !memcmp(plain + 56, c.eui64, 8) && !c.slaac_ready, "DAD NS before SLAAC address use");
	struct sim_client other = c;
	n = sim_client_tick(&c, BSSID, SSID, 2021, out, sizeof(out));
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(c.slaac_ready && rn == 72 && plain[40] == 136 && plain[44] == 0x20 &&
	      !checksum(plain + 8, 64, 32 + 58), "unsolicited host NA after DAD");
	n = ap_data(&other, plain, 72, 0x86dd, out, sizeof(out));
	sim_handle_frame(&other, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n, reply, sizeof(reply));
	CHECK(other.dad_conflict && !other.slaac_ready, "DAD conflict drops tentative address");
	uint8_t ns[64] = {0x60, 0, 0, 0, 0, 24, 58, 255};
	memcpy(ns + 8, ra + 8, 16);
	memcpy(ns + 24, plain + 8, 16);
	ns[40] = 135;
	memcpy(ns + 48, plain + 8, 16);
	sign_icmp6(ns);
	n = ap_data(&c, ns, sizeof(ns), 0x86dd, out, sizeof(out));
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n, reply, sizeof(reply));
	rn = sim_decrypt_data(&c, reply, n, plain, sizeof(plain), NULL);
	CHECK(rn == 72 && plain[40] == 136 && plain[44] == 0x60 &&
	      !memcmp(plain + 24, ns + 8, 16) && !memcmp(plain + 8, ns + 48, 16) &&
	      !memcmp(plain + 66, c.mac, 6) && !checksum(plain + 8, 64, 32 + 58),
	      "SLAAC solicited NA uses the target as source and requester as destination");
	memcpy(ra + 88, ra + 56, 32);
	ra[111] = 1;
	put16be(ra + 4, 80);
	sign_icmp6(ra);
	n = ap_data(&c, ra, sizeof(ra), 0x86dd, out, sizeof(out));
	sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, out, n, reply, sizeof(reply));
	CHECK(c.slaac_ready && !memcmp(c.ra_prefix, ra + 72, 8), "second PIO does not restart DAD");
	c.static_ip[0] = 10; /* isolate neighbor timer */
	c.next_arp = 180000;
	n = sim_client_tick(&c, BSSID, SSID, 5001, out, sizeof(out));
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(rn == 72 && plain[40] == 135 && !memcmp(plain + 48, ra + 8, 16) &&
	      !memcmp(plain + 8, ns + 48, 16) && !memcmp(out + 16, BSSID, 6) &&
	      !checksum(plain + 8, 64, 32 + 58), "unicast neighbor probe from SLAAC address");
	n = sim_client_tick(&c, BSSID, SSID, 125001, out, sizeof(out));
	rn = sim_decrypt_data(&c, out, n, plain, sizeof(plain), NULL);
	CHECK(rn == 72 && plain[40] == 135, "idle station refreshes bridge before FDB ages");
	c.prefix_until = 125021;
	sim_client_tick(&c, BSSID, SSID, 125021, out, sizeof(out));
	CHECK(!c.slaac_ready && !c.ra_prefix_len, "expired SLAAC address retired");
}

/* lifecycle: null keepalive framing, deauth reset */
static void test_lifecycle(void)
{
	struct sim_client c;
	sim_client_init(&c, BSSID, 11, SIM_SUITE_PSK2, PASS, SSID, NULL);
	uint8_t out[2400], reply[2400], air[2400];

	/* null-data frame must be type data / subtype 4 / to-DS */
	int n = sim_build_null(&c, BSSID, out, sizeof(out));
	CHECK(n == 24, "null frame length");
	uint16_t fc = (uint16_t)(out[0] | (out[1] << 8));
	CHECK(fc == 0x0148, "null fc = null-data|to-DS (not bogus mgmt)");
	CHECK(((fc >> 2) & 3) == 2 && ((fc >> 4) & 0xf) == 4, "null type/subtype");

	/* drive the client to CONNECTED, then deauth it */
	uint8_t anonce[32];
	memset(anonce, 7, 32);
	c.state = SIM_WAIT_M1;
	n = build_m1(&c, 100, anonce, air, sizeof(air));
	n = wrap_data(&c, air, n, out, sizeof(out));
	sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			 out, n, reply, sizeof(reply));
	n = build_m3(&c, 101, anonce, 16, SIM_MIC_SHA1, air, sizeof(air));
	n = wrap_data(&c, air, n, out, sizeof(out));
	sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			 out, n, reply, sizeof(reply));
	CHECK(c.state == SIM_CONNECTED, "connected before deauth");
	memcpy(c.spa, "\x0a\xff\x64\x2a", 4);
	c.sent_discover = 1;

	/* AP deauthenticates (e.g. inactivity): client must reset fully */
	uint8_t deauth[26];
	memset(deauth, 0, sizeof(deauth));
	deauth[0] = 0xc0; deauth[1] = 0x00;
	memcpy(deauth + 4, c.mac, 6);
	memcpy(deauth + 10, BSSID, 6);
	memcpy(deauth + 16, BSSID, 6);
	n = sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			     deauth, 26, reply, sizeof(reply));
	CHECK(n == 0 && c.state == SIM_IDLE, "deauth resets to idle");
	CHECK(c.gtk_len == 0 && !c.sent_discover && !c.got_offer,
	      "deauth clears session state");
	CHECK(c.spa[0] == 0, "deauth clears address");
	CHECK(!c.replay && !memcmp(c.tk, (uint8_t[16]){0}, 16), "deauth clears replay counter and TK");

	n = sim_client_tick(&c, BSSID, SSID, 10, out, sizeof(out));
	CHECK(n == 30 && c.state == SIM_AUTH_SENT, "auth rebuilt after deauth");
	CHECK(!sim_client_tick(&c, BSSID, SSID, 999, out, sizeof(out)) &&
	      sim_client_tick(&c, BSSID, SSID, 1010, out, sizeof(out)) == 30 &&
	      !sim_client_tick(&c, BSSID, SSID, 1030, out, sizeof(out)), "auth retry deadline");
	uint8_t mgmt[30] = {0xb0};
	memcpy(mgmt + 4, c.mac, 6);
	memcpy(mgmt + 10, BSSID, 6);
	memcpy(mgmt + 16, BSSID, 6);
	mgmt[26] = 2;
	CHECK(sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			       mgmt, 30, reply, sizeof(reply)) > 0 && c.state == SIM_ASSOC_SENT,
	      "auth success triggers assoc request");
	CHECK(!sim_client_tick(&c, BSSID, SSID, 1040, out, sizeof(out)) &&
	      !sim_client_tick(&c, BSSID, SSID, 1100, out, sizeof(out)), "no duplicate assoc request");
	mgmt[0] = 0x10; mgmt[26] = 0; mgmt[28] = 3; mgmt[29] = 0xc0;
	sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, mgmt, 30, reply, sizeof(reply));
	CHECK(c.state == SIM_WAIT_M1 && c.aid == 3, "association records the 14-bit AID");
	n = build_m1(&c, 1, anonce, air, sizeof(air));
	n = wrap_data(&c, air, n, out, sizeof(out));
	CHECK(sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
			       out, n, reply, sizeof(reply)) == 155, "new association can start at replay one");
	sim_handle_frame(&c, BSSID, SIM_SUITE_PSK2, SSID, PASS, mgmt, 30, reply, sizeof(reply));
	CHECK(c.state == SIM_SENT_M2, "delayed assoc response does not rewind handshake");
	sim_client_tick(&c, BSSID, SSID, 1200, out, sizeof(out));
	sim_client_tick(&c, BSSID, SSID, 11200, out, sizeof(out));
	CHECK(c.state == SIM_IDLE && !c.replay && !c.aid, "handshake timeout resets association");
}

static void test_scale(void)
{
	/* Four independent runs with the same AP, each with a distinct prefix.
	 * Interleave all the M1s before any M3, exercising SIM_MAX_CLIENTS
	 * live contexts. */
	static struct sim_client batch[SIM_MAX_CLIENTS];
	uint8_t pmk[32], eth[256], air[256], reply[256], nonce[32] = {1};
	int ok = sim_derive_pmk(PASS, SSID, pmk);
	for (int run = 0; run < 4; run++) {
		const uint8_t base[6] = {2, (uint8_t)run, 3, 4};
		for (int i = 0; i < SIM_MAX_CLIENTS; i++) {
			struct sim_client *c = batch + i;
			ok &= sim_client_init_pmk(c, BSSID, i, SIM_SUITE_PSK2, pmk, base);
			ok &= !memcmp(c->mac, base, 4) &&
			      (((c->mac[4] << 8) | c->mac[5]) == i);
			c->state = SIM_WAIT_M1;
			int n = build_m1(c, 1, nonce, eth, sizeof(eth));
			n = wrap_data(c, eth, n, air, sizeof(air));
			ok &= sim_handle_frame(c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
					       air, n, reply, sizeof(reply)) == 155;
		}
		for (int i = SIM_MAX_CLIENTS - 1; i >= 0; i--) {
			struct sim_client *c = batch + i;
			int n = build_m3(c, 2, nonce, 16, SIM_MIC_SHA1, eth, sizeof(eth));
			n = wrap_data(c, eth, n, air, sizeof(air));
			ok &= sim_handle_frame(c, BSSID, SIM_SUITE_PSK2, SSID, PASS,
					       air, n, reply, sizeof(reply)) == 133;
			ok &= c->state == SIM_CONNECTED && c->replay == 2;
		}
	}
	CHECK(ok, "four disjoint batches of SIM_MAX_CLIENTS interleaved PSK handshakes (offline)");
}

static int filter_result(int fd[2], uint8_t *rt, int len)
{
	uint8_t copy[512];
	if (send(fd[0], rt, len, 0) != len) return -1;
	return recv(fd[1], copy, sizeof(copy), MSG_DONTWAIT) == len;
}

static void test_monitor(void)
{
	/* Run the real kernel filter without CAP_NET_RAW or a radio. */
	uint8_t ap[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x50};
	uint8_t client[6] = {0x02, 0xab, 0xcd, 0xef, 0, 7};
	int fd[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fd) < 0) {
		CHECK(0, "test socketpair");
		return;
	}
	uint8_t last[6] = {0x02, 0xab, 0xcd, 0xef, 0, 9};
	CHECK(!sim_attach_filter(fd[1], ap, client, last), "attach station filter");
	uint8_t rt[512] = {0};
	const uint8_t *frame = NULL;
	for (int off = 66; off <= 322; off += 256) {
		put16le(rt + 2, off);
		uint8_t *f = rt + off;
		memcpy(f + 4, client, 6);
		memcpy(f + 10, ap, 6);
		f[0] = 0xb0;
		CHECK(filter_result(fd, rt, off + 30) == 1, "accept auth with variable radiotap length");
		f[0] = 0x10;
		CHECK(filter_result(fd, rt, off + 30) == 1, "accept assoc response");
		f[0] = 0x80;
		CHECK(!filter_result(fd, rt, off + 30), "reject beacon");
		f[0] = 0x88; f[1] = 2;
		CHECK(filter_result(fd, rt, off + 30) == 1, "accept QoS downlink");
		f[15] ^= 1;
		CHECK(!filter_result(fd, rt, off + 30), "reject other BSSID with same prefix");
		f[15] ^= 1;
		f[9] = 6;
		CHECK(!filter_result(fd, rt, off + 30), "reject suffix before configured range");
		f[9] = 10;
		CHECK(!filter_result(fd, rt, off + 30), "reject suffix after configured range");
		f[9] = 9;
		CHECK(filter_result(fd, rt, off + 30), "include last configured client");
		f[4] ^= 4;
		CHECK(!filter_result(fd, rt, off + 30), "reject another client range");
		f[4] = f[5] = 0x33;
		CHECK(!filter_result(fd, rt, off + 30), "reject unrelated IPv6 multicast");
		f[6] = 0xff;
		CHECK(filter_result(fd, rt, off + 30) == 1, "accept client's solicited-node multicast");
		memcpy(f + 6, "\0\0\0\1", 4);
		CHECK(filter_result(fd, rt, off + 30) == 1, "accept IPv6 all-nodes");
		f[4] = f[5] = 255;
		CHECK(!filter_result(fd, rt, off + 30), "reject partial broadcast MAC");
		memset(f + 4, 255, 6);
		CHECK(filter_result(fd, rt, off + 30) == 1, "accept broadcast");
		f[1] = 1;
		CHECK(!filter_result(fd, rt, off + 30), "reject uplink");
	}
	close(fd[0]); close(fd[1]);
	/* Multiple configured BSSIDs share one monitor filter. */
	uint8_t ap2[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x51};
	uint8_t ap3[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x52};
	const uint8_t aps[2][6] = {
		{ ap[0], ap[1], ap[2], ap[3], ap[4], ap[5] },
		{ ap2[0], ap2[1], ap2[2], ap2[3], ap2[4], ap2[5] },
	};
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fd) < 0) {
		CHECK(0, "test socketpair multi");
		return;
	}
	CHECK(!sim_attach_filter_multi(fd[1], &aps[0][0], 2, client, last),
	      "attach multi-BSS station filter");
	memset(rt, 0, sizeof(rt));
	put16le(rt + 2, 66);
	uint8_t *f = rt + 66;
	memcpy(f + 4, client, 6);
	f[0] = 0xb0;
	for (int i = 0; i < 2; i++) {
		memcpy(f + 10, aps[i], 6);
		CHECK(filter_result(fd, rt, 96) == 1, "accept configured BSSID");
	}
	memcpy(f + 10, ap3, 6);
	CHECK(!filter_result(fd, rt, 96), "reject unconfigured BSSID");
	close(fd[0]); close(fd[1]);
	struct sim_tx_rate r = { .mode = SIM_RT_LEGACY, .value = 54 };
	CHECK(sim_tx_radiotap(rt, &r) == 9 && rt[4] == 4 && rt[7] == 0 && rt[8] == 108,
	      "radiotap rate in 500 kb/s units after present bitmap");
	memset(&r, 0, sizeof(r));
	CHECK(sim_tx_radiotap(rt, &r) == 8 && !rt[4], "default rate has no radiotap rate field");
	r.mode = SIM_RT_HT; r.value = 15; r.nss = 2; r.bw = 1; r.sgi = 1;
	CHECK(sim_tx_radiotap(rt, &r) == 11 && rt[6] == 8 && rt[8] == 0x17 &&
	      rt[9] == 5 && rt[10] == 15, "radiotap HT40 MCS15 SGI");
	r.mode = SIM_RT_VHT; r.value = 9; r.nss = 2; r.bw = 2; r.sgi = 0;
	CHECK(sim_tx_radiotap(rt, &r) == 20 && rt[6] == 32 && rt[8] == 0x44 &&
	      rt[11] == 4 && rt[12] == 0x92, "radiotap VHT80 MCS9 NSS2");
	r.mode = SIM_RT_HE; r.value = 11; r.nss = 2; r.bw = 2;
	CHECK(sim_tx_radiotap(rt, &r) == 20 && rt[12] == 0xb2,
	      "radiotap HE80 MCS11 marker in VHT field");
	uint8_t data[24] = {0};
	data[0] = 0x08; data[4] = 0x02;
	CHECK(sim_is_unicast_data(data, sizeof(data)) &&
	      (data[4] = 1, !sim_is_unicast_data(data, sizeof(data))) &&
	      (data[0] = 0x00, !sim_is_unicast_data(data, sizeof(data))) &&
	      !sim_is_unicast_data(data, 23), "only unicast data uses the high data rate");
	memset(rt, 0, sizeof(rt));
	rt[2] = 26; rt[4] = 3; rt[7] = 128; rt[24] = 0x10;
	CHECK(sim_strip_radiotap(rt, 60, &frame) == 30 && frame == rt + 26,
	      "strip FCS after extended present and aligned TSFT");
	rt[24] |= 0x40;
	CHECK(!sim_strip_radiotap(rt, 60, &frame), "discard flagged bad FCS");
	rt[24] = 0;
	CHECK(!sim_strip_radiotap(rt, 49, &frame), "reject short 802.11 headers");
	rt[2] = 8;
	CHECK(!sim_strip_radiotap(rt, 60, &frame), "reject truncated extended present");
}

static void test_ack_slots(void)
{
	int owner[4] = { 3, 4, 5, 6 };
	unsigned char settled[4] = { 0, 0, 0, 0 };
	unsigned int next = 1;
	/* All owners unsettled: must fall back to round-robin, not fail. */
	CHECK(sim_ack_pick_slot(owner, settled, 4, &next) == 1,
	      "ack slot fallback rotates when every owner is unsettled");
	CHECK(sim_ack_pick_slot(owner, settled, 4, &next) == 2,
	      "ack slot fallback advances round-robin");
	settled[3] = 1;
	CHECK(sim_ack_pick_slot(owner, settled, 4, &next) == 3,
	      "settled owner slot is preferred");
	owner[0] = -1;
	CHECK(sim_ack_pick_slot(owner, settled, 4, &next) == 0,
	      "free slot is preferred over eviction");
}

int main(void)
{
	test_wire_vectors();
	test_keys();
	test_mgmt();
	test_data_cipher(SIM_SUITE_PSK2);
	test_data_cipher(SIM_SUITE_PSK3);
	test_handshake(SIM_SUITE_PSK2);
	test_handshake(SIM_SUITE_PSK3);
	test_dhcp();
	test_icmp();
	test_ra();
	test_lifecycle();
	test_scale();
	test_monitor();
	test_ack_slots();
	if (fails) {
		printf("\n%d test(s) FAILED\n", fails);
		return 1;
	}
	printf("\nsta_sim tests OK\n");
	return 0;
}

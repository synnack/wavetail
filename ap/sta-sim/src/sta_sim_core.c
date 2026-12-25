/* sta_sim core: crypto, frame builders, frame handlers.
 *
 * Wire formats mirror controller/src/ptk.rs exactly so the simulated
 * clients interoperate with both controller-keyed BSSes (ptk.rs does the
 * AP-side crypto) and real hostapd BSSes:
 *  - CCMP-128: B0 flags 0x59 (L=2, M=8), 13-byte nonce (TID || A2 || PN BE),
 *    AAD = 2-byte length prefix + masked 24-byte header; the 8-byte cipher
 *    header is mac80211-style [PN0,PN1,0,0x20,PN2..PN5].
 *  - GCMP-128: standard GCM, 12-byte nonce (A2 || PN), 24-byte AAD (no
 *    length prefix), 16-byte tag; same 8-byte header shape.
 *  - EAPoL-Key: full 802.1X header; MIC is AES-128-CMAC for standard
 *    hostapd BSSes, HMAC-SHA1 for controller-keyed BSSes (ptk.rs eapol_mic).
 */
#include "sta_sim.h"

#include <openssl/cmac.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>

/* ---- endian helpers ---- */
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}
static void put16be(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put16le(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = v >> 8; }
static void put32be(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}
static void put64be(uint8_t *p, uint64_t v)
{
	for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * (7 - i)));
}
static uint64_t be64(const uint8_t *p)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
	return v;
}

/* ---- crypto: PMK / PTK (both suites use 128-bit keys) ---- */
void sim_derive_pmk(const char *passphrase, const char *ssid, uint8_t out[32])
{
	PKCS5_PBKDF2_HMAC(passphrase, (int)strlen(passphrase),
			  (const unsigned char *)ssid, (int)strlen(ssid),
			  4096, EVP_sha1(), 32, out);
}

/* PRF-512 (802.11-2016 H.4.1): label || NUL || min/max(AA,SPA) ||
 * min/max(ANonce,SNonce); 64 bytes out. */
static void prf512(const uint8_t pmk[32], const uint8_t *b, size_t blen,
		   uint8_t out[64])
{
	static const char label[] = "Pairwise key expansion";
	uint8_t msg[22 + 1 + 76 + 1];
	size_t off = 0;
	memcpy(msg + off, label, sizeof(label) - 1); off += sizeof(label) - 1;
	msg[off++] = 0;
	memcpy(msg + off, b, blen); off += blen;
	for (uint8_t i = 0; i < 4; i++) {
		msg[off] = i;
		unsigned int len = 0;
		HMAC(EVP_sha1(), pmk, 32, msg, off + 1, out + i * 20, &len);
	}
}

void sim_derive_ptk(const uint8_t pmk[32],
		    const uint8_t aa[6], const uint8_t spa[6],
		    const uint8_t anonce[32], const uint8_t snonce[32],
		    uint8_t kck[16], uint8_t kek[16], uint8_t tk[16])
{
	const uint8_t *a1, *a2, *n1, *n2;
	if (memcmp(aa, spa, 6) <= 0) { a1 = aa; a2 = spa; } else { a1 = spa; a2 = aa; }
	if (memcmp(anonce, snonce, 32) <= 0) { n1 = anonce; n2 = snonce; }
	else { n1 = snonce; n2 = anonce; }
	uint8_t b[76], ptk[80];
	memcpy(b, a1, 6); memcpy(b + 6, a2, 6);
	memcpy(b + 12, n1, 32); memcpy(b + 44, n2, 32);
	prf512(pmk, b, sizeof(b), ptk);
	memcpy(kck, ptk, 16);
	memcpy(kek, ptk + 16, 16);
	memcpy(tk, ptk + 32, 16);
}

void sim_eui64(const uint8_t mac[6], uint8_t iid[8])
{
	iid[0] = mac[0] ^ 0x02; /* flip U/L bit */
	iid[1] = mac[1]; iid[2] = mac[2]; iid[3] = mac[3];
	iid[4] = 0xff; iid[5] = 0xfe;
	iid[6] = mac[4]; iid[7] = mac[5];
}

void sim_linklocal(const uint8_t mac[6], uint8_t out[16])
{
	memset(out, 0, 16);
	out[0] = 0xfe; out[1] = 0x80;
	sim_eui64(mac, out + 8);
}

/* ---- EAPoL ---- */
/* AES-128 ECB single block (portable across OpenSSL versions). */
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

/* CMAC (RFC 4493) over AES-128; EAPoL-Key messages are always >= 1 block. */
static void aes_cmac(const uint8_t kck[16], const uint8_t *msg, int len,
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
		for (int i = 0; i < 16; i++)
			x[i] ^= msg[(size_t)b * 16 + i];
		aes_ecb_block(kck, x, x);
	}
	for (int i = 0; i < 16; i++) x[i] ^= mlast[i];
	aes_ecb_block(kck, x, out);
}

static void eapol_mic(int algo, const uint8_t kck[16], const uint8_t *e,
		      int elen, uint8_t out[16])
{
	if (algo == SIM_MIC_SHA1) {
		uint8_t digest[20];
		unsigned int len = 0;
		HMAC(EVP_sha1(), kck, 16, e, (size_t)elen, digest, &len);
		memcpy(out, digest, 16);
	} else {
		aes_cmac(kck, e, elen, out);
	}
}

/* EAPoL-Key frame: eth(dst,src,0x888e) || 802.1X(ver,type,len) ||
 * desc(1) info(2) klen(2) replay(8) nonce(32) iv(16) rsc(8) kid(8)
 * mic(16) kdlen(2) kd. MIC covers the whole EAPoL packet (802.1X header
 * included) with the MIC field zeroed. */
#define EAPOL_ETH 14   /* ethernet header */
#define EAPOL_BODY 99  /* 802.1X hdr(4) + key fields (95) */
static int eapol_key_frame(uint8_t *out, int outsz, uint16_t key_info,
			   uint16_t key_len, uint64_t replay,
			   const uint8_t nonce[32], const uint8_t *kd,
			   int kdlen, int mic_algo, const uint8_t kck[16],
			   const uint8_t dst[6], const uint8_t src[6])
{
	int total = EAPOL_ETH + EAPOL_BODY + kdlen;
	if (total > outsz) return 0;
	uint8_t *e = out + EAPOL_ETH;
	e[0] = 2; e[1] = 3;              /* EAPOL v2001, EAPOL-Key */
	put16be(e + 2, EAPOL_BODY - 4);
	e[4] = 2;                        /* RSN key descriptor */
	put16be(e + 5, key_info);
	put16be(e + 7, key_len);
	put64be(e + 9, replay);
	memcpy(e + 17, nonce, 32);
	memset(e + 49, 0, 16);           /* key IV */
	memset(e + 65, 0, 8);            /* RSC */
	memset(e + 73, 0, 8);            /* key ID */
	memset(e + 81, 0, 16);           /* MIC */
	put16be(e + 97, (uint16_t)kdlen);
	if (kdlen) memcpy(e + 99, kd, (size_t)kdlen);
	eapol_mic(mic_algo, kck, e, EAPOL_BODY + kdlen, e + 81);
	memcpy(out, dst, 6); memcpy(out + 6, src, 6);
	out[12] = 0x88; out[13] = 0x8e;
	return total;
}

int sim_build_m2(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz)
{
	/* ver 2 | pairwise | MIC (no ACK, no SECURE); echoes M1 replay. */
	uint16_t key_info = 0x0002 | 0x0008 | 0x0100;
	return eapol_key_frame(out, outsz, key_info, 16, c->replay, c->snonce,
			       NULL, 0, c->mic, c->kck, bssid, c->mac);
}

int sim_build_m4(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz)
{
	/* ver 2 | pairwise | MIC | SECURE; echoes M3 replay. */
	uint16_t key_info = 0x0002 | 0x0008 | 0x0100 | 0x0200;
	return eapol_key_frame(out, outsz, key_info, 16, c->replay, c->snonce,
			       NULL, 0, c->mic, c->kck, bssid, c->mac);
}

/* AES-128 key wrap (RFC 3394) — unwrap the GTK KDE from M3. */
static int aes_kw_unwrap(const uint8_t kek[16], const uint8_t *in, int inlen,
			 uint8_t *out, int outsz)
{
	if (inlen < 24 || (inlen & 7) || outsz < inlen - 8) return 0;
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) return 0;
	int len = 0, ok = 0;
	if (EVP_DecryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek, NULL) == 1) {
		EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
		if (EVP_DecryptUpdate(ctx, out, &len, in, inlen) == 1) ok = 1;
	}
	EVP_CIPHER_CTX_free(ctx);
	return ok ? len : 0;
}

/* Wrap an ethernet-format EAPoL frame (dst,src,0x888e,pkt) into a to-DS
 * 802.11 data frame (a1=bssid, a2=SA, a3=DA) with SNAP encoding. */
static int wrap_eapol_80211(const struct sim_client *c, const uint8_t bssid[6],
			    const uint8_t *eth, int elen,
			    uint8_t *out, int outsz)
{
	int plen = elen - 14; /* EAPoL packet after dst/src/type */
	if (elen < 14 || plen < 0 || outsz < 34 + plen) return 0;
	put16le(out, 0x0288);            /* QoS data, to-DS */
	memset(out + 2, 0, 2);
	memcpy(out + 4, bssid, 6);       /* a1 = BSSID */
	memcpy(out + 10, c->mac, 6);     /* a2 = SA */
	memcpy(out + 16, eth, 6);        /* a3 = DA */
	put16le(out + 22, (uint16_t)(c->seq << 4));
	put16le(out + 24, 0);            /* QoS TID 0 */
	memcpy(out + 26, "\xaa\xaa\x03\x00\x00\x00", 6);
	out[32] = 0x88; out[33] = 0x8e;
	memcpy(out + 34, eth + 14, (size_t)plen); /* EAPoL packet */
	return 34 + plen;
}

/* Extract the GTK from M3 key data. The controller (ptk.rs build_eapol_m3)
 * wraps the WHOLE KDE blob (rsn_ie || gtk_kde, zero-padded) with AES-KW;
 * hostapd does the same for ver-2 descriptors. After unwrapping, scan for
 * the GTK KDE: 0xdd len 00:0f:ac:01 [keyid] [reserved] gtk. */
static int extract_gtk(const uint8_t kek[16], const uint8_t *kd, int kdlen,
		       uint8_t *gtk, int gsz)
{
	uint8_t unw[1600];
	int ulen = aes_kw_unwrap(kek, kd, kdlen, unw, sizeof(unw));
	const uint8_t *s = kd;
	int slen = kdlen;
	if (ulen > 0) { /* scan the unwrapped blob first */
		s = unw;
		slen = ulen;
	}
	for (int i = 0; i + 8 <= slen; i++) {
		if (memcmp(s + i, "\x00\x0f\xac\x01", 4) == 0) {
			/* i points at the OUI inside a KDE: [dd][len] OUI...
			 * [keyid][reserved] gtk. Length comes from the KDE
			 * header, not the rest of the buffer (padding!). */
			if (i >= 2 && s[i - 2] != 0xdd) continue;
			int glen = i >= 2 ? s[i - 1] - 6 : slen - i - 6;
			if (glen > 0 && glen <= gsz) {
				memcpy(gtk, s + i + 6, (size_t)glen);
				return glen;
			}
		}
	}
	return 0;
}

/* ---- mgmt frames ---- */
int sim_build_auth_req(const uint8_t mac[6], const uint8_t bssid[6],
		       uint16_t seq, uint8_t *out, int outsz)
{
	if (outsz < 30) return 0;
	put16le(out, 0x00b0);            /* auth, mgmt */
	memset(out + 2, 0, 2);           /* duration */
	memcpy(out + 4, bssid, 6);       /* DA */
	memcpy(out + 10, mac, 6);        /* SA */
	memcpy(out + 16, bssid, 6);      /* BSSID */
	put16le(out + 22, (uint16_t)(seq << 4));
	put16le(out + 24, 0);            /* open system */
	put16le(out + 26, 1);            /* transaction 1 */
	put16le(out + 28, 0);            /* status */
	return 30;
}

int sim_build_assoc_req(const struct sim_client *c, const uint8_t bssid[6],
			sim_suite_t suite, const char *ssid,
			uint8_t *out, int outsz)
{
	size_t slen = strlen(ssid);
	if (slen > 32) slen = 32;
	size_t need = 28 + 2 + slen + 2 + 22 + 2 + 8 + 2 + 4;
	if ((int)need > outsz) return 0;
	put16le(out, 0x0000);            /* assoc request */
	memset(out + 2, 0, 2);
	memcpy(out + 4, bssid, 6);
	memcpy(out + 10, c->mac, 6);
	memcpy(out + 16, bssid, 6);
	put16le(out + 22, (uint16_t)(c->seq << 4));
	put16le(out + 24, 0x0431);       /* ESS | short preamble | short slot */
	put16le(out + 26, 1);            /* listen interval */
	uint8_t *p = out + 28;
	*p++ = 0; *p++ = (uint8_t)slen;  /* SSID IE */
	memcpy(p, ssid, slen); p += slen;
	/* Supported Rates + Extended (mandatory rates for both bands) */
	*p++ = 1; *p++ = 8;
	memcpy(p, (const uint8_t[]){0x82, 0x84, 0x0b, 0x96, 0x0c, 0x12, 0x18, 0x24}, 8);
	p += 8;
	*p++ = 50; *p++ = 4;
	memcpy(p, (const uint8_t[]){0x30, 0x48, 0x60, 0x6c}, 4); /* 24,36,48,54 */
	p += 4;
	/* RSN IE: ver 1, group cipher, 1 pairwise, 1 AKM (PSK), capabilities */
	*p++ = 0x30; *p++ = 20;
	put16le(p, 1); p += 2;
	static const uint8_t ccmp[] = {0x00, 0x0f, 0xac, 0x04};
	static const uint8_t gcmp[] = {0x00, 0x0f, 0xac, 0x08};
	const uint8_t *cipher = (suite == SIM_SUITE_PSK3) ? gcmp : ccmp;
	memcpy(p, cipher, 4); p += 4;
	put16le(p, 1); p += 2;                       /* pairwise count */
	memcpy(p, cipher, 4); p += 4;
	put16le(p, 1); p += 2;                       /* AKM count */
	memcpy(p, (const uint8_t[]){0x00, 0x0f, 0xac, 0x02}, 4); p += 4; /* PSK */
	put16le(p, suite == SIM_SUITE_PSK3 ? 0x0040 : 0x0000); p += 2; /* MFPC */
	return (int)(p - out);
}

/* ---- data frames ---- */
static const uint8_t bcast_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

/* Masked header for AAD (24 bytes): FC || A1 || A2 || A3 || SC&0xf || QoS.
 * Mirrors ptk.rs ccmp_aad_encrypt / gcmp_aad_encrypt. */
static int data_aad(uint8_t aad[24], const uint8_t *frame)
{
	uint16_t fc = le16(frame) & (uint16_t)~0x3800u; /* clear retry/pwr/moredata */
	if (fc & 0x000c) fc &= (uint16_t)~0x0070u;      /* data: mask subtype low */
	fc &= (uint16_t)~0x8000u;                       /* clear order */
	fc |= 0x4000;                                   /* protected */
	put16be(aad, fc);
	memcpy(aad + 2, frame + 4, 6);
	memcpy(aad + 8, frame + 10, 6);
	memcpy(aad + 14, frame + 16, 6);
	put16be(aad + 20, (uint16_t)(le16(frame + 22) & 0x000f));
	aad[22] = (le16(frame) & 0x0080) ? (frame[24] & 0x0f) : 0;
	aad[23] = 0;
	return (le16(frame) & 0x0080) ? 24 : 22;
}

static void set_cipher_header(uint8_t *h, uint64_t pn)
{
	/* mac80211-style: [PN0,PN1,0,0x20,PN2..PN5] */
	h[0] = (uint8_t)pn; h[1] = (uint8_t)(pn >> 8); h[2] = 0; h[3] = 0x20;
	h[4] = (uint8_t)(pn >> 16); h[5] = (uint8_t)(pn >> 24);
	h[6] = (uint8_t)(pn >> 32); h[7] = (uint8_t)(pn >> 40);
}

/* RFC 3610 CCM with the 802.11 parameters (M=8, L=2): same B0 flags 0x59
 * and AAD construction as ptk.rs ccmp_encrypt_crypto_generic. */
static int ccmp_crypt(int enc, const uint8_t tk[16], const uint8_t nonce[13],
		      const uint8_t *aad, int aadlen, const uint8_t *in,
		      int inlen, uint8_t *out, uint8_t tag[8])
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) return 0;
	int len = 0, ok = 0, dummy = 0;
	ok = EVP_CipherInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL, enc) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 13, NULL) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 8, NULL) == 1 &&
	     EVP_CipherInit_ex(ctx, NULL, NULL, tk, nonce, -1) == 1;
	if (ok && !enc)
		ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 8, tag) == 1;
	if (ok) ok = EVP_CipherUpdate(ctx, NULL, &dummy, NULL, inlen) == 1;
	if (ok) ok = EVP_CipherUpdate(ctx, NULL, &dummy, aad, aadlen) == 1;
	if (ok) ok = EVP_CipherUpdate(ctx, out, &len, in, inlen) == 1;
	if (ok && !enc) ok = EVP_CipherFinal_ex(ctx, out + len, &dummy) == 1;
	if (ok && enc) ok = EVP_CipherFinal_ex(ctx, out + len, &dummy) == 1;
	if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 8, tag) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok ? len : 0;
}

/* GCM (GCMP-128): 12-byte nonce, 16-byte tag, AAD without length prefix. */
static int gcm_crypt(int enc, const uint8_t tk[16], const uint8_t nonce[12],
		     const uint8_t *aad, int aadlen, const uint8_t *in,
		     int inlen, uint8_t *out, uint8_t tag[16])
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) return 0;
	int len = 0, ok = 0, dummy = 0;
	ok = EVP_CipherInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL, enc) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
	     EVP_CipherInit_ex(ctx, NULL, NULL, tk, nonce, -1) == 1;
	if (ok && !enc) {
		ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1;
	}
	if (ok) ok = EVP_CipherUpdate(ctx, NULL, &dummy, aad, aadlen) == 1;
	if (ok) ok = EVP_CipherUpdate(ctx, out, &len, in, inlen) == 1;
	if (ok && !enc) ok = EVP_CipherFinal_ex(ctx, out + len, &dummy) == 1;
	if (ok && enc) ok = EVP_CipherFinal_ex(ctx, out + len, &dummy) == 1;
	if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok ? len : 0;
}

/* Encrypt one data frame: QoS + protected, SNAP/ethertype/L3 payload. */
static int enc_data(const uint8_t tk[16], int use_gcmp, uint16_t fc,
		    const uint8_t a1[6], const uint8_t a2[6],
		    const uint8_t a3[6], uint64_t pn, uint16_t ethertype,
		    const uint8_t *l3, int l3len, uint8_t *out, int outsz)
{
	uint8_t plain[1800];
	if (l3len < 0 || l3len > (int)sizeof(plain) - 8) return 0;
	memcpy(plain, "\xaa\xaa\x03\x00\x00\x00", 6);
	put16be(plain + 6, ethertype);
	memcpy(plain + 8, l3, (size_t)l3len);
	int pl = 8 + l3len;
	int taglen = use_gcmp ? 16 : 8;
	if (26 + pl + taglen > outsz) return 0;
	uint8_t *f = out;
	put16le(f, fc);
	memset(f + 2, 0, 2);
	memcpy(f + 4, a1, 6);
	memcpy(f + 10, a2, 6);
	memcpy(f + 16, a3, 6);
	memset(f + 22, 0, 2);            /* SC */
	f[24] = 0; f[25] = 0;            /* QoS TID 0 */
	set_cipher_header(f + 26, pn);
	uint8_t nonce13[13], nonce12[12];
	nonce13[0] = 0;                  /* TID */
	memcpy(nonce13 + 1, a2, 6);      /* A2 */
	for (int i = 0; i < 6; i++)
		nonce13[7 + i] = (uint8_t)(pn >> (8 * (5 - i)));
	memcpy(nonce12, nonce13 + 1, 12);
	uint8_t aad[24];
	int aadlen = data_aad(aad, f);
	int n;
	if (use_gcmp) {
		uint8_t tag[16];
		n = gcm_crypt(1, tk, nonce12, aad, aadlen, plain, pl, f + 34, tag);
		if (n <= 0) return 0;
		memcpy(f + 34 + n, tag, 16);
	} else {
		uint8_t tag[8];
		n = ccmp_crypt(1, tk, nonce13, aad, aadlen, plain, pl, f + 34, tag);
		if (n <= 0) return 0;
		memcpy(f + 34 + n, tag, 8);
	}
	return 34 + n + taglen;
}

int sim_build_data(struct sim_client *c, const uint8_t bssid[6],
		   uint16_t ethertype, const uint8_t *payload, int plen,
		   uint8_t *out, int outsz)
{
	/* uplink: to-DS, addr1 = BSSID, addr2 = STA, addr3 = DA */
	return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac, bcast_mac,
			++c->pn, ethertype, payload, plen, out, outsz);
}

int sim_build_ap_data(const struct sim_client *c, const uint8_t bssid[6],
		      const uint8_t src[6], sim_suite_t suite,
		      uint16_t ethertype, const uint8_t *payload, int plen,
		      uint8_t *out, int outsz)
{
	/* downlink: from-DS, addr1 = STA, addr2 = BSSID, addr3 = src */
	return enc_data(c->tk, suite == SIM_SUITE_PSK3, 0x4288, c->mac, bssid,
			src, c->pn, ethertype, payload, plen, out, outsz);
}

int sim_decrypt_data(const struct sim_client *c, const uint8_t *frame,
		     int len, uint8_t *out, int outsz)
{
	if (len < 34 + 16 || outsz < len) return 0;
	uint16_t fc = le16(frame);
	int qos = fc & 0x0080;
	int hlen = 24 + (qos ? 2 : 0);
	const uint8_t *h = frame + hlen;
	uint64_t pn = (uint64_t)h[0] | ((uint64_t)h[1] << 8) |
		      ((uint64_t)h[4] << 16) | ((uint64_t)h[5] << 24) |
		      ((uint64_t)h[6] << 32) | ((uint64_t)h[7] << 40);
	uint8_t nonce13[13], nonce12[12];
	nonce13[0] = qos ? (frame[24] & 0x0f) : 0;
	memcpy(nonce13 + 1, frame + 10, 6); /* A2 */
	for (int i = 0; i < 6; i++)
		nonce13[7 + i] = (uint8_t)(pn >> (8 * (5 - i)));
	memcpy(nonce12, nonce13 + 1, 12);
	uint8_t aad[24];
	int aadlen = data_aad(aad, frame);
	const uint8_t *tk = (frame[4] & 1) ? c->gtk : c->tk; /* multicast -> GTK */
	int n;
	if (c->use_gcmp) {
		uint8_t tag[16];
		memcpy(tag, frame + len - 16, 16);
		n = gcm_crypt(0, tk, nonce12, aad, aadlen, frame + hlen + 8,
			      len - hlen - 8 - 16, out, tag);
	} else {
		uint8_t tag[8];
		memcpy(tag, frame + len - 8, 8);
		n = ccmp_crypt(0, tk, nonce13, aad, aadlen, frame + hlen + 8,
			       len - hlen - 8 - 8, out, tag);
	}
	if (n <= 0) return 0;
	/* strip SNAP+ethertype */
	if (n > 8 && !memcmp(out, "\xaa\xaa\x03\x00\x00\x00", 6)) {
		memmove(out, out + 8, (size_t)n - 8);
		n -= 8;
	}
	return n;
}

int sim_build_null(struct sim_client *c, const uint8_t bssid[6],
		   uint8_t *out, int outsz)
{
	if (outsz < 24) return 0;
	put16le(out, 0x0140);            /* null (no data), to-DS */
	memset(out + 2, 0, 2);
	memcpy(out + 4, bssid, 6);
	memcpy(out + 10, c->mac, 6);
	memcpy(out + 16, bssid, 6);
	put16le(out + 22, (uint16_t)(c->seq << 4));
	c->seq++;
	return 24;
}

/* ---- checksums ---- */
static uint32_t sum_be(const uint8_t *p, int len)
{
	uint32_t s = 0;
	for (int i = 0; i + 1 < len; i += 2)
		s += ((uint32_t)p[i] << 8) | p[i + 1];
	if (len & 1) s += (uint32_t)p[len - 1] << 8;
	return s;
}
static uint16_t fold(uint32_t s)
{
	while (s >> 16) s = (s & 0xffff) + (s >> 16);
	return (uint16_t)(~s & 0xffff);
}
static uint16_t icmpv6_cksum(const uint8_t *src, const uint8_t *dst,
			     const uint8_t *icmp, int ilen)
{
	uint8_t buf[1800];
	memcpy(buf, src, 16);
	memcpy(buf + 16, dst, 16);
	memset(buf + 32, 0, 3);
	buf[35] = 58;
	buf[36] = (uint8_t)(ilen >> 24); buf[37] = (uint8_t)(ilen >> 16);
	buf[38] = (uint8_t)(ilen >> 8); buf[39] = (uint8_t)ilen;
	memcpy(buf + 40, icmp, (size_t)ilen);
	return fold(sum_be(buf, 40 + ilen));
}

/* ---- DHCP / RS ---- */
static int dhcp_opt(uint8_t *d, int sz, const struct sim_client *c, int request)
{
	if (sz < 300) return 0;
	memset(d, 0, 300);
	d[0] = 1; d[1] = 1; d[2] = 6; d[3] = 0;   /* op, htype, hlen, hops */
	put32be(d + 4, c->dhcp_xid);
	put16be(d + 10, 0x8000);                  /* broadcast flag */
	memcpy(d + 28, c->mac, 6);
	put32be(d + 236, 0x63825363);             /* magic cookie */
	uint8_t *o = d + 240;
	*o++ = 53; *o++ = 1; *o++ = request ? 3 : 1;
	if (request) {
		*o++ = 50; *o++ = 4; memcpy(o, c->spa, 4); o += 4;
		*o++ = 54; *o++ = 4; memcpy(o, c->dhcp_server, 4); o += 4;
	}
	*o++ = 55; *o++ = 4;
	o[0] = 1; o[1] = 3; o[2] = 6; o[3] = 15; o += 4;
	*o++ = 255;
	return (int)(o - d);
}

int sim_build_dhcp(struct sim_client *c, int request, const uint8_t bssid[6],
		   uint8_t *out, int outsz)
{
	uint8_t pkt[512];
	int d = dhcp_opt(pkt + 28, (int)sizeof(pkt) - 28, c, request);
	if (d <= 0) return 0;
	int udp_len = 8 + d, ip_len = 20 + udp_len;
	put16be(pkt, 0x4500);                     /* v4, IHL 5 */
	put16be(pkt + 2, (uint16_t)ip_len);
	put16be(pkt + 4, (uint16_t)(c->dhcp_xid & 0xffff));
	pkt[8] = 64; pkt[9] = 17;                 /* TTL, UDP */
	memset(pkt + 12, 0, 4);                   /* src 0.0.0.0 */
	memset(pkt + 16, 0xff, 4);                /* dst 255.255.255.255 */
	put16be(pkt + 20, 68);                    /* sport */
	put16be(pkt + 22, 67);                    /* dport */
	put16be(pkt + 24, (uint16_t)udp_len);
	put16be(pkt + 26, 0);                     /* UDP cksum: 0 OK over IPv4 */
	put16be(pkt + 10, fold(sum_be(pkt, 20)));
	return sim_build_data(c, bssid, 0x0800, pkt, ip_len, out, outsz);
}

int sim_build_rs(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz)
{
	uint8_t pkt[64];
	memset(pkt, 0, sizeof(pkt));
	pkt[0] = 0x60;                            /* v6 */
	put16be(pkt + 4, 12);                     /* payload len: 4 + LL option */
	pkt[6] = 58;                              /* ICMPv6 */
	pkt[7] = 255;
	memcpy(pkt + 8, c->lladdr, 16);           /* src */
	pkt[24 + 15] = 2;                         /* ff02::2 */
	uint8_t *icmp = pkt + 40;
	icmp[0] = 133;                            /* router solicitation */
	icmp[2] = 1; icmp[3] = 1;                 /* src LL addr option, 8 octets */
	memcpy(icmp + 4, c->mac, 6);
	put16be(icmp + 2, icmpv6_cksum(pkt + 8, pkt + 24, icmp, 12));
	const uint8_t mc[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x02};
	return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac, mc,
			++c->pn, 0x86dd, pkt, 52, out, outsz);
}

void sim_client_init(struct sim_client *c, const uint8_t bssid[6], int i,
		     sim_suite_t suite, const char *pass, const char *ssid,
		     const uint8_t mac_base[6])
{
	memset(c, 0, sizeof(*c));
	/* Deterministic, collision-free client MAC: 02 (locally administered)
	 * || last 3 bytes of the BSSID || 16-bit client index. Two BSSes on
	 * the same phy have consecutive BSSIDs (differ in the last octet),
	 * different phys differ earlier — so distinct BSSes never produce
	 * overlapping ranges. For two instances against the SAME BSS, set a
	 * distinct base with -M (mac_base). */
	if (mac_base) {
		memcpy(c->mac, mac_base, 6);
		c->mac[4] = (uint8_t)i;
		c->mac[5] = (uint8_t)(i >> 8);
	} else {
		c->mac[0] = 0x02;
		c->mac[1] = bssid[3];
		c->mac[2] = bssid[4];
		c->mac[3] = bssid[5];
		c->mac[4] = (uint8_t)i;
	}
	c->mac[5] = (uint8_t)i;
	/* never the BSSID itself (index 0 would equal bssid[3..5] + 0 only if
	 * the BSSID's first byte is 0x02 and bytes 1..2 are 0 — harmless, but
	 * shift the range anyway) */
	if (!memcmp(c->mac, bssid, 6)) c->mac[5] = (uint8_t)(i + 1);
	c->dhcp_xid = 0xc1de0000u | (uint32_t)i;
	c->use_gcmp = (suite == SIM_SUITE_PSK3);
	sim_linklocal(c->mac, c->lladdr);
	sim_eui64(c->mac, c->eui64);
	sim_derive_pmk(pass, ssid, c->pmk);
	c->state = SIM_IDLE;
}

/* ---- handlers ---- */
static int handle_eapol(struct sim_client *c, const uint8_t bssid[6],
			const uint8_t *e, int elen,
			uint8_t *reply, int rsz)
{
	if (elen < EAPOL_BODY || e[0] != 2 || e[1] != 3 || e[4] != 2) return 0;
	uint16_t key_info = be16(e + 5);
	uint64_t replay = be64(e + 9);
	int kdlen = be16(e + 97);
	if (elen < EAPOL_BODY + kdlen) return 0;

	if (!(key_info & 0x0100)) {
		/* M1: ACK set, no MIC, no SECURE. A retransmitted M1 (same
		 * replay counter) while we're waiting for M3 must be answered
		 * with a fresh M2 — same SNonce, idempotent. */
		if (!(key_info & 0x0080) || (key_info & 0x0200)) return 0;
		int resend = replay == c->replay && c->state == SIM_SENT_M2;
		if (!resend) {
			if (replay <= c->replay && c->state != SIM_IDLE)
				return 0;
			memcpy(c->anonce, e + 17, 32);
			c->replay = replay;
			if (RAND_bytes(c->snonce, 32) != 1) return 0;
			sim_derive_ptk(c->pmk, bssid, c->mac, c->anonce,
				       c->snonce, c->kck, c->kek, c->tk);
			c->state = SIM_SENT_M2;
			time(&c->state_time);
		}
		{
			uint8_t eth[1600];
			int en = sim_build_m2(c, bssid, eth, sizeof(eth));
			if (en <= 0) return 0;
			return wrap_eapol_80211(c, bssid, eth, en, reply, rsz);
		}
	}

	/* M3: ACK | MIC | SECURE (+ encrypted KDE); descriptor ver in low bits */
	if ((key_info & 0x0380) != 0x0380) return 0;
	uint8_t work[1600];
	if (EAPOL_BODY + kdlen > (int)sizeof(work)) return 0;
	memcpy(work, e, (size_t)(EAPOL_BODY + kdlen));
	uint8_t mic_copy[16], want[16];
	memcpy(mic_copy, work + 81, 16);
	memset(work + 81, 0, 16);
	eapol_mic(c->mic, c->kck, work, EAPOL_BODY + kdlen, want);
	if (memcmp(want, mic_copy, 16) != 0) {
		/* try the other algorithm (controller uses HMAC-SHA1,
		 * hostapd uses CMAC); remember which one matched for M4 */
		int other = (c->mic == SIM_MIC_CMAC) ? SIM_MIC_SHA1 : SIM_MIC_CMAC;
		eapol_mic(other, c->kck, work, EAPOL_BODY + kdlen, want);
		if (memcmp(want, mic_copy, 16) != 0) return 0;
		c->mic = other;
	}
	c->replay = replay;
	/* GTK KDE: the whole key-data blob is AES-KW wrapped; unwrap, then
	 * scan for 00:0f:ac:01 (keyid + reserved follow, then the GTK). */
	if (kdlen > 0) {
		uint8_t gtk[64];
		int n = extract_gtk(c->kek, work + 99, kdlen, gtk, sizeof(gtk));
		if (n > 0 && n <= (int)sizeof(c->gtk)) {
			memcpy(c->gtk, gtk, (size_t)n);
			c->gtk_len = n;
		}
	}
	c->sent_m4 = 1;
	c->state = SIM_CONNECTED;
	time(&c->state_time);
	{
		uint8_t eth[1600];
		int en = sim_build_m4(c, bssid, eth, sizeof(eth));
		if (en <= 0) return 0;
		return wrap_eapol_80211(c, bssid, eth, en, reply, rsz);
	}
}

/* l3: decrypted payload (SNAP already stripped). peer: the requester's MAC
 * (802.11 addr3 of the downlink frame). */
static int handle_plain(struct sim_client *c, const uint8_t bssid[6],
			const uint8_t *l3, int n, const uint8_t peer[6],
			uint8_t *reply, int rsz)
{
	(void)peer;
	if (n < 20) return 0;
	uint8_t ver = l3[0] >> 4;
	if (ver == 4) {
		int ihl = (l3[0] & 0xf) * 4;
		if (ihl < 20 || n < ihl) return 0;
		/* ARP for our address -> reply (payload = raw ARP frame) */
		if (n >= ihl + 28 && l3[9] == 0 && be16(l3 + ihl + 6) == 1 &&
		    memcmp(l3 + ihl + 24, c->spa, 4) == 0 && c->spa[0]) {
			uint8_t rp[28];
			put16be(rp, 1); put16be(rp + 2, 0x0800);
			rp[4] = 6; rp[5] = 4;
			put16be(rp + 6, 2);            /* reply */
			memcpy(rp + 8, c->mac, 6);
			memcpy(rp + 14, c->spa, 4);
			memcpy(rp + 18, l3 + ihl + 8, 6);  /* sender MAC */
			memcpy(rp + 24, l3 + ihl + 14, 4); /* sender IP */
			return enc_data(c->tk, c->use_gcmp, 0x4188, bssid,
					c->mac, peer, ++c->pn, 0x0806, rp,
					28, reply, rsz);
		}
		if (l3[9] == 1 && !memcmp(l3 + 16, c->spa, 4)) {
			/* ICMP to our address: answer echo requests */
			const uint8_t *icmp = l3 + ihl;
			int ilen = n - ihl;
			if (ilen >= 8 && icmp[0] == 8) {
				uint8_t rp[1800];
				memcpy(rp, l3, (size_t)ihl);
				memcpy(rp + 12, l3 + 16, 4); /* src = our addr */
				memcpy(rp + 16, l3 + 12, 4); /* dst = pinger */
				memcpy(rp + ihl, icmp, (size_t)ilen);
				rp[ihl] = 0; /* echo reply */
				put16be(rp + ihl + 2, 0);
				put16be(rp + ihl + 2, fold(sum_be(rp + ihl, ilen)));
				put16be(rp + 10, 0);
				put16be(rp + 10, fold(sum_be(rp, ihl)));
				return enc_data(c->tk, c->use_gcmp, 0x4188,
						bssid, c->mac, peer, ++c->pn,
						0x0800, rp, ihl + ilen,
						reply, rsz);
			}
			return 0;
		}
		if (l3[9] != 17) return 0;
		const uint8_t *udp = l3 + ihl;
		if (n - ihl < 8 + 240) return 0;
		if (be16(udp) != 67 || be16(udp + 2) != 68) return 0;
		const uint8_t *d = udp + 8;
		if (be32(d + 236) != 0x63825363) return 0;
		if (be32(d + 4) != c->dhcp_xid) return 0;
		int olen = n - ihl - 8 - 240;
		const uint8_t *o = d + 240;
		uint8_t msgtype = 0, have_srv = 0, srv[4] = {0};
		for (int i = 0; i + 2 <= olen;) {
			if (o[i] == 0) { i++; continue; }
			if (o[i] == 255) break;
			int l2 = o[i + 1];
			if (i + 2 + l2 > olen) break;
			if (o[i] == 53 && l2 == 1) msgtype = o[i + 2];
			if (o[i] == 54 && l2 == 4) {
				memcpy(srv, o + i + 2, 4);
				have_srv = 1;
			}
			i += 2 + l2;
		}
		if (msgtype == 2 && have_srv) { /* OFFER -> REQUEST */
			memcpy(c->spa, d + 16, 4);
			memcpy(c->dhcp_server, srv, 4);
			c->got_offer = 1;
			return sim_build_dhcp(c, 1, bssid, reply, rsz);
		}
		if (msgtype == 5) { /* ACK: we own the address */
			memcpy(c->spa, d + 16, 4);
			c->state = SIM_DHCP_BOUND;
			time(&c->state_time);
		}
		return 0;
	}
	if (ver != 6 || n < 48 || l3[6] != 58) return 0;
	const uint8_t *icmp = l3 + 40;
	int ilen = n - 40;
	if (icmp[0] == 135) { /* neighbor solicitation for our address */
		/* target address at icmp+8; match our lladdr (or RA-derived) */
		int match = 0;
		if (ilen >= 24) {
			if (memcmp(icmp + 8, c->lladdr, 16) == 0) match = 1;
			else if (c->ra_prefix_len &&
				 !memcmp(icmp + 8, c->ra_prefix, 8) &&
				 !memcmp(icmp + 12, c->lladdr + 8, 4))
				match = 1; /* SLAAC addr: prefix + iid */
		}
		if (match) {
			uint8_t rp[96];
			memcpy(rp, l3, 40);           /* IPv6 hdr */
			memcpy(rp + 24, icmp + 8, 16); /* dst = target */
			memcpy(rp + 8, c->lladdr, 16); /* src = our ll */
			uint8_t *na = rp + 40;
			na[0] = 136;                   /* neighbor advertisement */
			na[1] = 0;
			na[4] = 0xe0;                  /* R,S,O flags */
			memset(na + 5, 0, 3);
			memcpy(na + 8, icmp + 8, 16);  /* target */
			na[24] = 2; na[25] = 1;        /* TLLA option */
			memcpy(na + 26, c->mac, 6);
			memset(na + 32, 0, 4);
			put16be(na + 2, icmpv6_cksum(rp + 8, rp + 24, na, 32));
			return enc_data(c->tk, c->use_gcmp, 0x4188, bssid,
					c->mac, peer, ++c->pn, 0x86dd, rp,
					72, reply, rsz);
		}
		return 0;
	}
	if (icmp[0] == 134) { /* RA: record a PIO if present */
		int off = 16;
		while (off + 2 <= ilen) {
			int l8 = icmp[off + 1] * 8;
			if (l8 <= 0 || off + l8 > ilen) break;
			if (icmp[off] == 3 && l8 >= 32) {
				c->ra_prefix_len = icmp[off + 2];
				c->ra_lifetime = be32(icmp + off + 4);
				memcpy(c->ra_prefix, icmp + off + 16, 16);
			}
			off += l8;
		}
		return 0;
	}
	if (icmp[0] == 128 && ilen >= 8) { /* echo request -> reply */
		uint8_t rp[1800];
		memcpy(rp, l3, 40);
		memcpy(rp + 24, l3 + 8, 16);  /* our addr -> dst of reply */
		memcpy(rp + 8, l3 + 24, 16);  /* requester -> src of reply */
		memcpy(rp + 40, icmp, (size_t)ilen);
		rp[40] = 129;                 /* echo reply */
		put16be(rp + 42, icmpv6_cksum(rp + 8, rp + 24, rp + 40, ilen));
		return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac,
				peer, ++c->pn, 0x86dd, rp, 40 + ilen,
				reply, rsz);
	}
	return 0;
}

static int handle_data(struct sim_client *c, const uint8_t bssid[6],
		       const uint8_t *frame, int len,
		       uint8_t *reply_buf, int reply_sz)
{
	uint16_t fc = le16(frame);
	int qos = fc & 0x0080;
	int hlen = 24 + (qos ? 2 : 0);
	if (fc & 0x4000) { /* protected: DHCP/ICMP/etc. */
		if (memcmp(frame + 4, c->mac, 6) != 0) return 0; /* not for us */
		uint8_t plain[1800];
		int n = sim_decrypt_data(c, frame, len, plain, sizeof(plain));
		if (n <= 0) return 0;
		return handle_plain(c, bssid, plain, n, frame + 16,
				    reply_buf, reply_sz);
	}
	/* unprotected: EAPoL only */
	const uint8_t *b = frame + hlen;
	int n = len - hlen;
	if (n < 8 + EAPOL_BODY) return 0;
	if (memcmp(b, "\xaa\xaa\x03\x00\x00\x00", 6) || b[6] != 0x88 || b[7] != 0x8e)
		return 0;
	if (memcmp(frame + 4, c->mac, 6) != 0) return 0;
	return handle_eapol(c, bssid, b + 8, n - 8, reply_buf, reply_sz);
}

int sim_handle_frame(struct sim_client *c, const uint8_t bssid[6],
		     sim_suite_t suite, const char *ssid, const char *pass,
		     const uint8_t *frame, int len,
		     uint8_t *reply_buf, int reply_sz)
{
	(void)pass; /* PMK already derived in sim_client_init */
	(void)suite; (void)ssid;
	if (len < 24) return 0;
	uint16_t fc = le16(frame);
	uint8_t type = (uint8_t)((fc >> 2) & 3);
	uint8_t stype = (uint8_t)((fc >> 4) & 0xf);
	if (type == 2)
		return handle_data(c, bssid, frame, len, reply_buf, reply_sz);
	if (type != 0) return 0;
	if (memcmp(frame + 4, c->mac, 6) != 0 || memcmp(frame + 10, bssid, 6) != 0)
		return 0;
	if (stype == 0xb) { /* auth response */
		if (len < 30) return 0;
		if (le16(frame + 24) == 0 && le16(frame + 26) == 2 &&
		    le16(frame + 28) == 0) {
			c->state = SIM_ASSOC_SENT;
			time(&c->state_time);
			return sim_build_assoc_req(c, bssid, suite, ssid,
						   reply_buf, reply_sz);
		}
	} else if (stype == 1) { /* assoc response */
		if (len < 30) return 0;
		if (le16(frame + 26) == 0) {
			c->aid = (uint16_t)(le16(frame + 28) & 0x3fff);
			c->state = SIM_WAIT_M1;
			time(&c->state_time);
		}
	}
	return 0;
}

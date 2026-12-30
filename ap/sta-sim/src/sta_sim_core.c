/* Band selector for association capabilities: 0 = 2G, 1 = 5G. */
int sim_band_5g;

/* sta_sim core: crypto, frame builders, frame handlers.
 *
 * EVP handles CCM's AAD length encoding. Both ciphers take the masked
 * header in 802.11 wire order and the PN in big-endian nonce order.
 */
/* Protocol references: 802.11-2020 §9.2.4.1.3/§9.2.4.1.4/§9.2.4.3/§9.2.4.5, §9.3.2.1/§9.3.2.2, §9.3.3.5/§9.3.3.11, §9.4.2.24, §12.4.5, §12.5.3.3/§12.5.5.3, §12.7.1.3/§12.7.2/§12.7.3, §12.7.6.4/§12.7.6.5; RFC 3394/3610/4106/4493, RFC 2131/2132, RFC 4861/4862/6106, RFC 768/791/8200/4443/1071. */
#include "sta_sim.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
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
/* WPA/WPA2-PSK PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 256)
 * (802.11-2020 §12.7.1.3 PSK derivation). */
int sim_derive_pmk(const char *passphrase, const char *ssid, uint8_t out[32])
{
	return PKCS5_PBKDF2_HMAC(passphrase, (int)strlen(passphrase),
				 (const unsigned char *)ssid, (int)strlen(ssid),
				 4096, EVP_sha1(), 32, out) == 1;
}

/* PTK = PRF-X(PMK, "Pairwise key expansion", Min/Max(AA,SPA) ||
 * Min/Max(ANonce,SNonce)) (802.11-2020 §12.7.1.3/§12.7.1.6.2). */
int sim_derive_ptk(enum sim_mic mic, const uint8_t pmk[32],
		    const uint8_t aa[6], const uint8_t spa[6],
		    const uint8_t anonce[32], const uint8_t snonce[32],
		    uint8_t kck[16], uint8_t kek[16], uint8_t tk[16])
{
	const uint8_t *a1, *a2, *n1, *n2;
	if (memcmp(aa, spa, 6) <= 0) { a1 = aa; a2 = spa; } else { a1 = spa; a2 = aa; }
	if (memcmp(anonce, snonce, 32) <= 0) { n1 = anonce; n2 = snonce; }
	else { n1 = snonce; n2 = anonce; }
	static const char label[] = "Pairwise key expansion";
	uint8_t b[76], ptk[64];
	memcpy(b, a1, 6); memcpy(b + 6, a2, 6);
	memcpy(b + 12, n1, 32); memcpy(b + 44, n2, 32);
	int ok = 0;
	if (mic == SIM_MIC_SHA1) {
		/* PSK: label with NUL, context and zero-based 8-bit counter. */
		uint8_t msg[sizeof(label) + sizeof(b) + 1];
		memcpy(msg, label, sizeof(label));
		memcpy(msg + sizeof(label), b, sizeof(b));
		for (int i = 0; i < 3; i++) {
			msg[sizeof(msg) - 1] = (uint8_t)i;
			if (!HMAC(EVP_sha1(), pmk, 32, msg, sizeof(msg), ptk + 20*i, NULL))
				goto out;
		}
	} else if (mic == SIM_MIC_CMAC) {
		/* PSK-SHA256: KDF-384 with little-endian counter and bit length. */
		uint8_t msg[2 + sizeof(label) - 1 + sizeof(b) + 2];
		memcpy(msg + 2, label, sizeof(label) - 1);
		memcpy(msg + 2 + sizeof(label) - 1, b, sizeof(b));
		put16le(msg + sizeof(msg) - 2, 384);
		for (int i = 0; i < 2; i++) {
			put16le(msg, i + 1);
			if (!HMAC(EVP_sha256(), pmk, 32, msg, sizeof(msg), ptk + 32*i, NULL))
				goto out;
		}
	} else {
		goto out;
	}
	memcpy(kck, ptk, 16);
	memcpy(kek, ptk + 16, 16);
	memcpy(tk, ptk + 32, 16);
	ok = 1;
out:
	OPENSSL_cleanse(ptk, sizeof(ptk));
	return ok;
}

/* EUI-64 interface identifier from a 48-bit MAC (RFC 4291 §2.5.1;
 * RFC 4862 §5.3 link-local address creation). */
void sim_eui64(const uint8_t mac[6], uint8_t iid[8])
{
	iid[0] = mac[0] ^ 0x02; /* flip U/L bit */
	iid[1] = mac[1]; iid[2] = mac[2];
	iid[3] = 0xff; iid[4] = 0xfe;
	memcpy(iid + 5, mac + 3, 3);
}

/* IPv6 link-local address fe80::/64 + EUI-64 (RFC 4862 §5.3). */
void sim_linklocal(const uint8_t mac[6], uint8_t out[16])
{
	memset(out, 0, 16);
	out[0] = 0xfe; out[1] = 0x80;
	sim_eui64(mac, out + 8);
}

/* ---- EAPoL ---- */
/* EAPOL-Key MIC: HMAC-SHA1 or AES-128-CMAC (RFC 4493) over the 802.1X
 * EAPOL frame with the MIC field zeroed (802.11-2020 §12.7.2/§12.7.3). */
static int eapol_mic(int algo, const uint8_t kck[16], const uint8_t *e,
		      int elen, uint8_t out[16])
{
	uint8_t digest[20];
	size_t len;
	int cmac = algo == SIM_MIC_CMAC;
	if (!EVP_Q_mac(NULL, cmac ? "CMAC" : "HMAC", NULL,
		       cmac ? "AES-128-CBC" : "SHA1", NULL, kck, 16,
		       e, (size_t)elen, digest, sizeof(digest), &len) || len < 16)
		return 0;
	memcpy(out, digest, 16);
	return 1;
}

/* The authenticator checks M2 against the exact association RSNE. */
#define RSNE_LEN 22
/* Build an RSN element (802.11-2020 §9.4.2.24) with the negotiated
 * group/pairwise cipher suites and AKM selectors. */
static void build_rsne(uint8_t out[RSNE_LEN], int gcmp, enum sim_mic mic)
{
	uint8_t pairwise = gcmp ? 8 : 4;
	uint8_t akm = mic == SIM_MIC_CMAC ? 6 : 2;
	const uint8_t rsne[RSNE_LEN] = {
		48, 20, 1, 0, 0, 15, 172, 4,                 /* group CCMP */
		1, 0, 0, 15, 172, pairwise,
		1, 0, 0, 15, 172, akm,
		0, 0                                          /* no PMF */
	};
	memcpy(out, rsne, sizeof(rsne));
}

/* EAPoL-Key frame: eth(dst,src,0x888e) || 802.1X(ver,type,len) ||
 * desc(1) info(2) klen(2) replay(8) nonce(32) iv(16) rsc(8) kid(8)
 * mic(16) kdlen(2) kd. MIC covers the whole EAPoL packet (802.1X header
 * included) with the MIC field zeroed. */
#define EAPOL_ETH 14   /* ethernet header */
#define EAPOL_BODY 99  /* 802.1X hdr(4) + key fields (95) */
/* Build an EAPOL-Key frame (802.11-2020 §12.7.2/§12.7.3; descriptor
 * version and key-info bits, key nonce, replay counter, MIC). */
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
	put16be(e + 2, EAPOL_BODY - 4 + kdlen);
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
	if (!eapol_mic(mic_algo, kck, e, EAPOL_BODY + kdlen, e + 81)) return 0;
	memcpy(out, dst, 6); memcpy(out + 6, src, 6);
	out[12] = 0x88; out[13] = 0x8e;
	return total;
}

int sim_build_m2(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz)
{
	uint8_t rsne[RSNE_LEN];
	build_rsne(rsne, c->use_gcmp, c->mic);
	return eapol_key_frame(out, outsz, c->mic | 0x0108, 0, c->replay, c->snonce,
			       rsne, sizeof(rsne), c->mic, c->kck, bssid, c->mac);
}

int sim_build_m4(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz)
{
	static const uint8_t zero[32] = {0};
	return eapol_key_frame(out, outsz, c->mic | 0x0308, 0, c->replay, zero,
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
	EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
	int final;
	ok = EVP_DecryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, kek, NULL) == 1 &&
	     EVP_DecryptUpdate(ctx, out, &len, in, inlen) == 1 && len == inlen - 8 &&
	     EVP_DecryptFinal_ex(ctx, out + len, &final) == 1 && final == 0;
	EVP_CIPHER_CTX_free(ctx);
	return ok ? len : 0;
}

/* Wrap an ethernet-format EAPoL frame (dst,src,0x888e,pkt) into a to-DS
 * 802.11 data frame (a1=bssid, a2=SA, a3=DA) with SNAP encoding. */
/* Wrap EAPOL in an 802.11 data frame (802.11-2020 §9.3.2.1.1/§9.3.2.1.4
 * LLC/SNAP 0x888e, §9.2.4.1.4 ToDS/FromDS address mapping). */
static int wrap_eapol_80211(struct sim_client *c, const uint8_t bssid[6],
			    const uint8_t *eth, int elen,
			    uint8_t *out, int outsz)
{
	int plen = elen - 14; /* EAPoL packet after dst/src/type */
	if (elen < 14 || plen < 0 || outsz < 34 + plen) return 0;
	/* Client -> AP data is to-DS: addr1 = BSSID (RA), addr2 = STA (TA),
	 * addr3 = DA. From-DS (0x0288) is dropped by the AP's RX filter —
	 * verified via iw station dump rx counters. */
	put16le(out, 0x0188);
	memset(out + 2, 0, 2);
	memcpy(out + 4, bssid, 6);       /* a1 = BSSID (RA) */
	memcpy(out + 10, c->mac, 6);     /* a2 = SA (TA) */
	memcpy(out + 16, eth, 6);        /* a3 = DA */
	put16le(out + 22, (uint16_t)(c->seq++ << 4));
	put16le(out + 24, 7);            /* EAPOL */
	memcpy(out + 26, "\xaa\xaa\x03\x00\x00\x00", 6);
	out[32] = 0x88; out[33] = 0x8e;
	memcpy(out + 34, eth + 14, (size_t)plen); /* EAPoL packet */
	return 34 + plen;
}

/* The AP's RSNE can list several pairwise ciphers and AKMs (e.g. FT). */
static int rsne_matches(const struct sim_client *c, const uint8_t *ie, int len)
{
	uint8_t expected[RSNE_LEN];
	build_rsne(expected, c->use_gcmp, c->mic);
	if (len < 6 || memcmp(ie, expected + 2, 6)) return 0;
	int off = 6;
	for (int selector = 10; selector <= 16; selector += 6) {
		if (len - off < 2) return 0;
		int count = le16(ie + off), match = 0;
		off += 2;
		if (count > (len - off) / 4) return 0;
		for (int i = 0; i < count; i++, off += 4)
			if (!memcmp(ie + off, expected + selector, 4)) match = 1;
		if (!match) return 0;
	}
	/* With no IGTK or protected management path, an MFPR BSS is unusable. */
	return off == len || (len - off >= 2 && !(le16(ie + off) & 0x40));
}

static int parse_key_data(const struct sim_client *c, const uint8_t *unw, int len,
			  uint8_t gtk[16], uint8_t *id)
{
	int rsn = 0, found = 0;
	for (int off = 0; off < len;) {
		int type = unw[off++];
		/* hostapd pads with dd and zeros; the controller uses zeros. */
		if ((type == 0xdd || type == 0) && (off == len || !unw[off])) {
			while (off < len) if (unw[off++]) return 0;
			break;
		}
		if (off == len) return 0;
		int size = unw[off++];
		if (size > len - off) return 0;
		const uint8_t *ie = unw + off;
		if (type == 48) {
			if (rsn || !rsne_matches(c, ie, size)) return 0;
			rsn = 1;
		} else if (type == 0xdd && size >= 4 &&
			   !memcmp(ie, "\x00\x0f\xac\x01", 4)) {
			if (found || size != 22) return 0;
			*id = ie[4] & 3;
			memcpy(gtk, ie + 6, 16);
			found = 1;
		}
		off += size;
	}
	return rsn && found;
}

/* Extract the GTK KDE from M3 key data (802.11-2020 §12.7.2 KDE/GTK KDE,
 * RFC 3394 AES key unwrap with KEK). */
static int extract_gtk(const struct sim_client *c, const uint8_t *kd, int kdlen,
		       uint8_t gtk[16], uint8_t *id)
{
	uint8_t unw[1600];
	int len = aes_kw_unwrap(c->kek, kd, kdlen, unw, sizeof(unw));
	int ok = parse_key_data(c, unw, len, gtk, id);
	OPENSSL_cleanse(unw, sizeof(unw));
	return ok;
}

/* ---- mgmt frames ---- */
/* Build an 802.11 Authentication frame (802.11-2020 §9.3.3.11; SAE
 * algorithm 3 and transaction/status fields §9.4.1.1/§9.4.1.2/§9.4.1.9). */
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

/* Build an Association/Reassociation Request (802.11-2020 §9.3.3.5/
 * §9.3.3.7) with SSID, supported rates and RSNE (§9.4.2.24). */
int sim_build_assoc_req(const struct sim_client *c, const uint8_t bssid[6],
			sim_suite_t suite, const char *ssid,
			uint8_t *out, int outsz)
{
	size_t slen = strlen(ssid);
	if (slen > 32) return 0;
	static const uint8_t wmm[] = {221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0};
	size_t need = 28 + 2 + slen + 6 + RSNE_LEN + sizeof(wmm);
	if ((int)need > outsz) return 0;
	put16le(out, 0x0000);            /* assoc request */
	memset(out + 2, 0, 2);
	memcpy(out + 4, bssid, 6);
	memcpy(out + 10, c->mac, 6);
	memcpy(out + 16, bssid, 6);
	put16le(out + 22, (uint16_t)(c->seq << 4));
	put16le(out + 24, sim_band_5g ? 0x0011 : 0x0431);
	put16le(out + 26, 1);            /* listen interval */
	uint8_t *p = out + 28;
	*p++ = 0; *p++ = (uint8_t)slen;  /* SSID IE */
	memcpy(p, ssid, slen); p += slen;
	/* Supported Rates per the AP's own advertisement (basic_rates=240,
	 * supported=240 360 480 540): the client must cover the AP's basic
	 * rate (24 Mbps) or the AP rejects the association. Units: 500 kb/s,
	 * 0x80=basic. Same set works on both bands here. */
	*p++ = 1; *p++ = 4;
	memcpy(p, (const uint8_t[]){0xb0, 0x48, 0x60, 0x6c}, 4); /* 24* 36 48 54 */
	p += 4;
	build_rsne(p, suite == SIM_SUITE_PSK3, c->mic);
	p += RSNE_LEN;
	memcpy(p, wmm, sizeof(wmm)); p += sizeof(wmm);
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
	put16le(aad, fc);
	memcpy(aad + 2, frame + 4, 6);
	memcpy(aad + 8, frame + 10, 6);
	memcpy(aad + 14, frame + 16, 6);
	put16le(aad + 20, (uint16_t)(le16(frame + 22) & 0x000f));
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
/* CCMP encrypt/decrypt per 802.11-2020 §12.5.3.3/§12.5.3.4 and RFC 3610
 * CCM (M=8, L=2, AAD Table 12-6). */
static int ccmp_crypt(int enc, const uint8_t tk[16], const uint8_t nonce[13],
		      const uint8_t *aad, int aadlen, const uint8_t *in,
		      int inlen, uint8_t *out, uint8_t tag[8])
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) return 0;
	int len = 0, ok = 0, dummy = 0;
	ok = EVP_CipherInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL, enc) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 13, NULL) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 8, enc ? NULL : tag) == 1 &&
	     EVP_CipherInit_ex(ctx, NULL, NULL, tk, nonce, -1) == 1;
	if (ok) ok = EVP_CipherUpdate(ctx, NULL, &dummy, NULL, inlen) == 1;
	if (ok) ok = EVP_CipherUpdate(ctx, NULL, &dummy, aad, aadlen) == 1;
	if (ok) ok = EVP_CipherUpdate(ctx, out, &len, in, inlen) == 1;
	if (ok) ok = EVP_CipherFinal_ex(ctx, out + len, &dummy) == 1;
	if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 8, tag) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok ? len : 0;
}

/* GCM (GCMP-128): 12-byte nonce, 16-byte tag, AAD without length prefix. */
/* GCMP encrypt/decrypt per 802.11-2020 §12.5.5.3/§12.5.5.4 and RFC 4106
 * AES-GCM (AAD = masked 802.11 header). */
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
	if (ok) ok = EVP_CipherFinal_ex(ctx, out + len, &dummy) == 1;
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
	if (34 + pl + taglen > outsz || !pn || pn >> 48) return 0;
	uint8_t *f = out;
	put16le(f, fc);
	memset(f + 2, 0, 2);
	memcpy(f + 4, a1, 6);
	memcpy(f + 10, a2, 6);
	memcpy(f + 16, a3, 6);
	put16le(f + 22, (uint16_t)(pn << 4));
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

int sim_build_ap_data_to(const struct sim_client *c, const uint8_t bssid[6],
			 const uint8_t a1[6], const uint8_t src[6],
			 sim_suite_t suite, uint16_t ethertype,
			 const uint8_t *payload, int plen,
			 uint8_t *out, int outsz)
{
	/* downlink: from-DS, addr1 = a1, addr2 = BSSID, addr3 = src */
	int group = a1[0] & 1;
	int n = enc_data(group ? c->gtk : c->tk, !group && suite == SIM_SUITE_PSK3,
			 0x4288, a1, bssid, src, c->pn + 1, ethertype, payload,
			 plen, out, outsz);
	if (n > 0 && group) out[29] |= c->gtk_id << 6;
	return n;
}

int sim_build_ap_data(const struct sim_client *c, const uint8_t bssid[6],
		      const uint8_t src[6], sim_suite_t suite,
		      uint16_t ethertype, const uint8_t *payload, int plen,
		      uint8_t *out, int outsz)
{
	return sim_build_ap_data_to(c, bssid, c->mac, src, suite, ethertype,
				    payload, plen, out, outsz);
}

static int decrypt_data(const struct sim_client *c, const uint8_t *frame,
			int len, uint8_t *out, int outsz, uint16_t *etype,
			uint64_t *last_pn)
{
	if (len < 24) return 0;
	uint16_t fc = le16(frame);
	int qos = fc & 0x0080;
	int hlen = 24 + (qos ? 2 : 0) + (qos && (fc & 0x8000) ? 4 : 0);
	int group = frame[4] & 1;
	int gcmp = !group && c->use_gcmp;
	int cryptlen = len - hlen - 8 - (gcmp ? 16 : 8);
	if (cryptlen <= 8 || outsz < cryptlen || !(fc & 0x4000)) return 0;
	const uint8_t *h = frame + hlen;
	if (h[2] || (h[3] & 0x3f) != 0x20 || (h[3] >> 6) != (group ? c->gtk_id : 0) ||
	    (group && c->gtk_len != 16)) return 0;
	uint64_t pn = (uint64_t)h[0] | ((uint64_t)h[1] << 8) |
		      ((uint64_t)h[4] << 16) | ((uint64_t)h[5] << 24) |
		      ((uint64_t)h[6] << 32) | ((uint64_t)h[7] << 40);
	if (last_pn && pn <= *last_pn) return 0;
	uint8_t nonce13[13], nonce12[12];
	nonce13[0] = qos ? (frame[24] & 0x0f) : 0;
	memcpy(nonce13 + 1, frame + 10, 6); /* A2 */
	for (int i = 0; i < 6; i++)
		nonce13[7 + i] = (uint8_t)(pn >> (8 * (5 - i)));
	memcpy(nonce12, nonce13 + 1, 12);
	uint8_t aad[24];
	int aadlen = data_aad(aad, frame);
	const uint8_t *tk = group ? c->gtk : c->tk;
	int n;
	if (gcmp) {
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
	if (n != cryptlen || memcmp(out, "\xaa\xaa\x03\x00\x00\x00", 6)) return 0;
	if (last_pn) *last_pn = pn;
	if (etype) *etype = be16(out + 6);
	memmove(out, out + 8, (size_t)n - 8);
	return n - 8;
}

int sim_decrypt_data(const struct sim_client *c, const uint8_t *frame,
		     int len, uint8_t *out, int outsz, uint16_t *etype)
{
	return decrypt_data(c, frame, len, out, outsz, etype, NULL);
}

int sim_build_null(struct sim_client *c, const uint8_t bssid[6],
		   uint8_t *out, int outsz)
{
	if (outsz < 24) return 0;
	/* null-data (subtype 4, type data), to-DS: FC = 0x0148 */
	put16le(out, 0x0148);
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
	return fold(sum_be(src, 16) + sum_be(dst, 16) + 58 + ilen + sum_be(icmp, ilen));
}

/* ---- DHCP / RS ---- */
static int dhcp_opt(uint8_t *d, int sz, const struct sim_client *c, int request)
{
	if (sz < 300) return 0;
	memset(d, 0, 300);
	d[0] = 1; d[1] = 1; d[2] = 6; d[3] = 0;   /* op, htype, hlen, hops */
	put32be(d + 4, c->dhcp_xid);
	if (c->renewing) memcpy(d + 12, c->spa, 4); /* ciaddr */
	else put16be(d + 10, 0x8000);               /* broadcast flag */
	memcpy(d + 28, c->mac, 6);
	put32be(d + 236, 0x63825363);             /* magic cookie */
	uint8_t *o = d + 240;
	*o++ = 53; *o++ = 1; *o++ = request ? 3 : 1;
	if (request && !c->renewing) {
		*o++ = 50; *o++ = 4; memcpy(o, c->spa, 4); o += 4;
		*o++ = 54; *o++ = 4; memcpy(o, c->dhcp_server, 4); o += 4;
	}
	*o++ = 55; *o++ = 4;
	o[0] = 1; o[1] = 3; o[2] = 6; o[3] = 15; o += 4;
	*o++ = 255;
	return 300; /* BOOTP minimum, padded with zeros */
}

/* Build a DHCPv4 DISCOVER/REQUEST (RFC 2131 §4.1, RFC 2132 §2/§9). */
int sim_build_dhcp(struct sim_client *c, int request, const uint8_t bssid[6],
		   uint8_t *out, int outsz)
{
	uint8_t pkt[512] = {0};
	int d = dhcp_opt(pkt + 28, (int)sizeof(pkt) - 28, c, request);
	if (d <= 0) return 0;
	int udp_len = 8 + d, ip_len = 20 + udp_len;
	put16be(pkt, 0x4500);                     /* v4, IHL 5 */
	put16be(pkt + 2, (uint16_t)ip_len);
	put16be(pkt + 4, (uint16_t)(c->dhcp_xid & 0xffff));
	pkt[8] = 64; pkt[9] = 17;                 /* TTL, UDP */
	const uint8_t *dst = bcast_mac;
	if (c->renewing) memcpy(pkt + 12, c->spa, 4);
	if (c->renewing && c->now_ms < c->rebind_at) {
		memcpy(pkt + 16, c->dhcp_server, 4);
		dst = c->dhcp_peer;
	} else {
		memset(pkt + 16, 0xff, 4);
	}
	put16be(pkt + 20, 68);                    /* sport */
	put16be(pkt + 22, 67);                    /* dport */
	put16be(pkt + 24, (uint16_t)udp_len);
	put16be(pkt + 26, 0);                     /* UDP cksum: 0 OK over IPv4 */
	put16be(pkt + 10, fold(sum_be(pkt, 20)));
	return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac, dst,
			++c->pn, 0x0800, pkt, ip_len, out, outsz);
}

static void retire_lease(struct sim_client *c)
{
	memset(c->spa, 0, sizeof(c->spa));
	c->next_arp = 0;
	c->sent_discover = c->got_offer = c->renewing = c->retries = 0;
	c->lease_until = c->renew_at = c->rebind_at = c->next_tx = 0;
	c->state = SIM_CONNECTED;
}

static int dhcp_tick(struct sim_client *c, const uint8_t bssid[6],
		     uint8_t *out, int outsz)
{
	uint64_t now = c->now_ms;
	if (c->state == SIM_DHCP_BOUND) {
		if (!c->renew_at || now < c->renew_at || now < c->next_tx) return 0;
		if (!c->renewing && RAND_bytes((uint8_t *)&c->dhcp_xid, sizeof(c->dhcp_xid)) != 1)
			return 0;
		c->renewing = 1;
		/* Unicast at T1, broadcast from T2 until the lease expires. */
		uint64_t end = now < c->rebind_at ? c->rebind_at : c->lease_until;
		uint64_t wait = (end - now) / 2;
		c->next_tx = now + (wait < 60000 ? 60000 : wait);
		if (c->next_tx > end) c->next_tx = end;
		return sim_build_dhcp(c, 1, bssid, out, outsz);
	}
	if (c->static_ip[0] || now < c->next_tx) return 0;
	if (c->got_offer && c->retries >= 3) retire_lease(c);
	if (!c->sent_discover && RAND_bytes((uint8_t *)&c->dhcp_xid, sizeof(c->dhcp_xid)) != 1)
		return 0;
	c->next_tx = now + 3000;
	c->sent_discover = 1;
	if (c->got_offer) c->retries++;
	return sim_build_dhcp(c, c->got_offer, bssid, out, outsz);
}

/* Build an IPv6 Router Solicitation (RFC 4861 §4.1/§6.3.7). */
int sim_build_rs(struct sim_client *c, const uint8_t bssid[6],
		 uint8_t *out, int outsz)
{
	uint8_t pkt[64];
	memset(pkt, 0, sizeof(pkt));
	pkt[0] = 0x60;                            /* v6 */
	put16be(pkt + 4, 16);                     /* RS header + SLLA option */
	pkt[6] = 58;                              /* ICMPv6 */
	pkt[7] = 255;
	memcpy(pkt + 8, c->lladdr, 16);           /* src */
	pkt[24] = 0xff; pkt[25] = 2; pkt[39] = 2; /* link-local all routers */
	uint8_t *icmp = pkt + 40;
	icmp[0] = 133;                            /* router solicitation */
	icmp[8] = 1; icmp[9] = 1;
	memcpy(icmp + 10, c->mac, 6);
	put16be(icmp + 2, icmpv6_cksum(pkt + 8, pkt + 24, icmp, 16));
	const uint8_t mc[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x02};
	return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac, mc,
			++c->pn, 0x86dd, pkt, 56, out, outsz);
}

/* Build a DAD Neighbor Solicitation with unspecified source and no SLLAO
 * (RFC 4861 §4.3, RFC 4862 §5.4.2). */
static int build_dad(struct sim_client *c, const uint8_t bssid[6],
		     uint8_t *out, int outsz)
{
	/* NS from the unspecified address, without a source LL option. */
	uint8_t pkt[64] = {0x60, 0, 0, 0, 0, 24, 58, 255};
	uint8_t mc[6] = {0x33, 0x33, 0xff};
	pkt[24] = 0xff; pkt[25] = 2; pkt[35] = 1; pkt[36] = 0xff;
	memcpy(pkt + 37, c->eui64 + 5, 3);
	memcpy(mc + 3, c->eui64 + 5, 3);
	pkt[40] = 135;
	memcpy(pkt + 48, c->lladdr, 16);
	if (c->ll_ready) memcpy(pkt + 48, c->ra_prefix, 8);
	put16be(pkt + 42, icmpv6_cksum(pkt + 8, pkt + 24, pkt + 40, 24));
	return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac, mc,
			++c->pn, 0x86dd, pkt, sizeof(pkt), out, outsz);
}

/* An unsolicited host NA after DAD also lets the local breakout proxy
 * learn the new binding when the AP suppresses multicast flooding. */
/* Build a Neighbor Advertisement (RFC 4861 §4.4/§7.2.4/§7.2.6). */
static int build_na(struct sim_client *c, const uint8_t bssid[6],
		    const uint8_t target[16], const uint8_t *requester,
		    const uint8_t *peer, uint8_t *out, int outsz)
{
	static const uint8_t all_nodes[6] = {0x33,0x33,0,0,0,1};
	uint8_t pkt[72] = {0x60, 0, 0, 0, 0, 32, 58, 255};
	memcpy(pkt + 8, target, 16);
	if (requester) memcpy(pkt + 24, requester, 16);
	else {
		pkt[24] = 0xff; pkt[25] = 2; pkt[39] = 1;
		peer = all_nodes;
	}
	uint8_t *na = pkt + 40;
	na[0] = 136;
	na[4] = requester ? 0x60 : 0x20; /* Override, Solicited for unicast; never Router */
	memcpy(na + 8, target, 16);
	na[24] = 2; na[25] = 1;
	memcpy(na + 26, c->mac, 6);
	put16be(na + 2, icmpv6_cksum(pkt + 8, pkt + 24, na, 32));
	return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac, peer,
			++c->pn, 0x86dd, pkt, sizeof(pkt), out, outsz);
}

/* Null frames keep the 802.11 association alive but never reach a bridge.
 * Announce the lease and periodically check the advertising router with
 * unicast NUD so even idle stations remain in the bridge forwarding table. */
static int neighbor_tick(struct sim_client *c, const uint8_t bssid[6],
			 uint8_t *out, int outsz)
{
	if (c->spa[0] && (c->state == SIM_DHCP_BOUND || c->static_ip[0]) &&
	    c->now_ms >= c->next_arp) {
		uint8_t arp[28] = {0, 1, 8, 0, 6, 4, 0, 1};
		memcpy(arp + 8, c->mac, 6);
		memcpy(arp + 14, c->spa, 4);
		memcpy(arp + 24, c->spa, 4);
		c->next_arp = c->now_ms + 180000;
		return sim_build_data(c, bssid, 0x0806, arp, sizeof(arp), out, outsz);
	}
	if (!c->ll_ready || c->now_ms < c->next_neighbor) return 0;
	c->next_neighbor = c->now_ms + 120000;
	if (c->now_ms >= c->router_until)
		return build_na(c, bssid, c->lladdr, NULL, NULL, out, outsz);
	uint8_t ns[72] = {0x60, 0, 0, 0, 0, 32, 58, 255};
	memcpy(ns + 8, c->lladdr, 16);
	if (c->slaac_ready) memcpy(ns + 8, c->ra_prefix, 8);
	memcpy(ns + 24, c->router_ip, 16);
	ns[40] = 135;
	memcpy(ns + 48, c->router_ip, 16);
	ns[64] = 1; ns[65] = 1;
	memcpy(ns + 66, c->mac, 6);
	put16be(ns + 42, icmpv6_cksum(ns + 8, ns + 24, ns + 40, 32));
	return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac, c->router_mac,
			++c->pn, 0x86dd, ns, sizeof(ns), out, outsz);
}

void sim_client_reset(struct sim_client *c)
{
	size_t off = offsetof(struct sim_client, kck);
	OPENSSL_cleanse((uint8_t *)c + off, sizeof(*c) - off);
}

void sim_client_tx_failed(struct sim_client *c)
{
	/* A constructed M4 or DAD probe may never have reached the device.
	 * Restart with fresh keys instead of rolling back a packet number. */
	sim_client_reset(c);
	c->next_tx = c->now_ms + 1000;
}

int sim_client_init(struct sim_client *c, const uint8_t bssid[6], int i,
		     sim_suite_t suite, const char *pass, const char *ssid,
		     const uint8_t mac_base[6])
{
	uint8_t pmk[32];
	int ok = sim_derive_pmk(pass, ssid, pmk) &&
		 sim_client_init_pmk(c, bssid, i, suite, pmk, mac_base);
	OPENSSL_cleanse(pmk, sizeof(pmk));
	return ok;
}

int sim_mac_suffix_even(int idx)
{
	/* Keep both suffix-byte LSBs clear so every client hashes to the same
	 * HA controller regardless of whether the 16-bit index crosses 0x100.
	 * Use the high suffix byte as well so 512-client radios stay unique. */
	return ((idx & 0x7f) << 1) | (((idx >> 7) << 1) << 8);
}

int sim_client_init_pmk(struct sim_client *c, const uint8_t bssid[6], int i,
			sim_suite_t suite, const uint8_t pmk[32], const uint8_t mac_base[6])
{
	memset(c, 0, sizeof(*c));
	/* BSSes sharing a suffix need distinct -M prefixes. */
	if (mac_base) {
		memcpy(c->mac, mac_base, 4);
	} else {
		c->mac[0] = 0x02;
		memcpy(c->mac + 1, bssid + 3, 3);
	}
	if (i < 0 || i > 65535 || (c->mac[0] & 3) != 2) return 0;
	int start = mac_base ? be16(mac_base + 4) : 0;
	i += start;
	if (!memcmp(c->mac, bssid, 4) && start <= be16(bssid + 4) && i >= be16(bssid + 4))
		i++;
	if (i > 65535) return 0;
	put16be(c->mac + 4, (uint16_t)i);
	c->mic = SIM_MIC_SHA1;
	c->use_gcmp = (suite == SIM_SUITE_PSK3);
	sim_linklocal(c->mac, c->lladdr);
	sim_eui64(c->mac, c->eui64);
	memcpy(c->pmk, pmk, sizeof(c->pmk));
	return 1;
}

static void transition(struct sim_client *c, enum sim_state state)
{
	c->state = state;
	c->next_tx = 0;
	c->retries = 0;
}

/* Restart a stale association if neither unicast nor group protected
 * traffic has been received in a full router advertisement interval. */
#define SIM_RX_TIMEOUT_MS 1800000

/* One transmission at a time. Deadlines are monotonic milliseconds; idle
 * polling and channel activity must not change the retransmission rate. */
int sim_client_tick(struct sim_client *c, const uint8_t bssid[6], const char *ssid,
		    uint64_t now, uint8_t *out, int outsz)
{
	c->now_ms = now;
	if (c->state < SIM_CONNECTED) {
		if (now < c->next_tx) return 0;
		if (c->state == SIM_ASSOC_SENT && !c->next_tx) {
			/* The auth response already triggered the first request. */
			c->next_tx = now + 1000;
			return 0;
		}
		if (c->state == SIM_WAIT_M1 || c->state == SIM_SENT_M2) {
			if (c->next_tx) sim_client_reset(c);
			else c->next_tx = now + 10000;
			return 0;
		}
		if (c->retries >= 5) sim_client_reset(c);
		if (c->state == SIM_IDLE) transition(c, SIM_AUTH_SENT);
		c->next_tx = now + 1000;
		c->retries++;
		if (c->state == SIM_AUTH_SENT)
			return sim_build_auth_req(c->mac, bssid, c->seq++, out, outsz);
		int n = sim_build_assoc_req(c, bssid, c->use_gcmp, ssid, out, outsz);
		c->seq++;
		return n;
	}
	if (c->rx_deadline && now >= c->rx_deadline) {
		sim_client_reset(c);
		return 0;
	}
	if (c->lease_until && now >= c->lease_until) retire_lease(c);
	if (!c->next_keepalive) {
		c->next_keepalive = now + 15000;
		c->next_neighbor = now + 5000;
	}
	if (c->ra_prefix_len && now >= c->prefix_until) {
		c->ra_prefix_len = 0;
		c->slaac_ready = 0;
		c->dad_until = 0;
		c->dad_conflict = 0;
		c->sent_rs = 0;
	}
	if (!c->dad_conflict && (!c->ll_ready || (c->ra_prefix_len == 64 && !c->slaac_ready))) {
		if (!c->dad_until) {
			int n = build_dad(c, bssid, out, outsz);
			if (n > 0) c->dad_until = now + 1000;
			return n;
		}
		if (now >= c->dad_until) {
			if (!c->ll_ready) {
				c->ll_ready = 1;
				c->dad_until = 0;
			} else {
				uint8_t addr[16];
				memcpy(addr, c->ra_prefix, 8);
				memcpy(addr + 8, c->eui64, 8);
				int n = build_na(c, bssid, addr, NULL, NULL, out, outsz);
				if (n > 0) {
					c->slaac_ready = 1;
					c->dad_until = 0;
				}
				return n;
			}
		}
	}
	/* IPv6 discovery never waits for a DHCPv4 server. */
	if (c->ll_ready && !c->ra_prefix_len && now >= c->next_rs) {
		c->next_rs = now + 4000;
		c->sent_rs++;
		return sim_build_rs(c, bssid, out, outsz);
	}
	int n = dhcp_tick(c, bssid, out, outsz);
	if (n) return n;
	n = neighbor_tick(c, bssid, out, outsz);
	if (n) return n;
	if (now >= c->next_keepalive) {
		c->next_keepalive = now + 15000;
		return sim_build_null(c, bssid, out, outsz);
	}
	return 0;
}

/* ---- handlers ---- */
static int handle_eapol(struct sim_client *c, const uint8_t bssid[6],
			const uint8_t *e, int elen,
			uint8_t *reply, int rsz)
{
	if (elen < EAPOL_BODY || (e[0] != 1 && e[0] != 2) || e[1] != 3 ||
	    e[4] != 2 || be16(e + 7) != 16) return 0;
	uint16_t key_info = be16(e + 5);
	uint64_t replay = be64(e + 9);
	int kdlen = be16(e + 97);
	if (be16(e + 2) != EAPOL_BODY - 4 + kdlen || elen < EAPOL_BODY + kdlen)
		return 0;
	uint8_t eth[EAPOL_ETH + EAPOL_BODY + RSNE_LEN];
	if (key_info == (0x0088 | c->mic)) {
		if (c->state != SIM_WAIT_M1 && c->state != SIM_SENT_M2) return 0;
		int same = c->state == SIM_SENT_M2 && !memcmp(c->anonce, e + 17, 32);
		if (c->state == SIM_SENT_M2 &&
		    (replay < c->replay || (replay == c->replay && !same))) return 0;
		if (!same) {
			memcpy(c->anonce, e + 17, 32);
			if (RAND_bytes(c->snonce, 32) != 1 ||
			    !sim_derive_ptk(c->mic, c->pmk, bssid, c->mac, c->anonce,
					    c->snonce, c->kck, c->kek, c->pending_tk)) {
				sim_client_reset(c);
				return 0;
			}
		}
		c->replay = replay;
		int en = sim_build_m2(c, bssid, eth, sizeof(eth));
		int n = wrap_eapol_80211(c, bssid, eth, en, reply, rsz);
		if (n > 0 && c->state != SIM_SENT_M2) {
			transition(c, SIM_SENT_M2);
		}
		return n;
	}

	/* Initial M3: pairwise, Install, ACK, MIC, Secure, wrapped key data.
	 * Only the Key Data field is encrypted during this exchange. */
	if (key_info != (0x13c8 | c->mic) || c->state < SIM_SENT_M2 ||
	    replay < c->replay || (replay == c->replay && !c->sent_m4) ||
	    memcmp(c->anonce, e + 17, 32)) return 0;
	uint8_t work[1600];
	if (EAPOL_BODY + kdlen > (int)sizeof(work)) return 0;
	memcpy(work, e, (size_t)(EAPOL_BODY + kdlen));
	uint8_t want[16], gtk[16], id = 0;
	memset(work + 81, 0, 16);
	if (!eapol_mic(c->mic, c->kck, work, EAPOL_BODY + kdlen, want) ||
	    CRYPTO_memcmp(want, e + 81, 16) ||
	    !extract_gtk(c, e + EAPOL_BODY, kdlen, gtk, &id)) return 0;
	if (c->sent_m4 && (id != c->gtk_id || CRYPTO_memcmp(gtk, c->gtk, 16))) {
		OPENSSL_cleanse(gtk, sizeof(gtk));
		return 0;
	}
	c->replay = replay;
	int en = sim_build_m4(c, bssid, eth, sizeof(eth));
	int n = wrap_eapol_80211(c, bssid, eth, en, reply, rsz);
	/* Answer retries without reinstalling keys or restarting DHCP. */
	if (n > 0 && !c->sent_m4) {
		memcpy(c->tk, c->pending_tk, sizeof(c->tk));
		OPENSSL_cleanse(c->pending_tk, sizeof(c->pending_tk));
		memcpy(c->gtk, gtk, sizeof(gtk));
		c->gtk_len = sizeof(gtk);
		c->gtk_id = id;
		/* The authenticated Key RSC is the group's last PN, little endian. */
		uint64_t rsc = 0;
		for (int i = 0; i < 6; i++) rsc |= (uint64_t)e[65+i] << (8*i);
		for (int tid = 0; tid < 16; tid++) c->rx_pn[1][tid] = rsc;
		c->sent_m4 = 1;
		c->rx_deadline = c->now_ms + SIM_RX_TIMEOUT_MS;
		memcpy(c->spa, c->static_ip, 4);
		transition(c, SIM_CONNECTED);
	}
	OPENSSL_cleanse(gtk, sizeof(gtk));
	return n;
}

static int our_ipv6(const struct sim_client *c, const uint8_t *addr)
{
	return (c->ll_ready && !memcmp(addr, c->lladdr, 16)) ||
	       (c->slaac_ready && !memcmp(addr, c->ra_prefix, 8) &&
		!memcmp(addr + 8, c->eui64, 8));
}

static const uint8_t all_nodes_ip[16] = {0xff, 2, [15] = 1};

static int valid_options(const uint8_t *p, int len, int dad)
{
	while (len) {
		if (len < 2 || !p[1] || p[1] * 8 > len) return 0;
		if ((p[0] == 1 || p[0] == 2) && p[1] != 1) return 0;
		if (dad && p[0] == 1) return 0; /* unspecified source forbids SLLAO */
		len -= p[1] * 8;
		p += p[1] * 8;
	}
	return 1;
}

static void handle_ra(struct sim_client *c, const uint8_t *ip, int len, const uint8_t peer[6])
{
	const uint8_t *ra = ip + 40;
	if (!c->ll_ready || ip[7] != 255 || ip[8] != 0xfe || (ip[9] & 0xc0) != 0x80 ||
	    (!our_ipv6(c, ip + 24) && memcmp(ip + 24, all_nodes_ip, 16)) ||
	    len < 16 || !valid_options(ra + 16, len - 16, 0)) return;
	if (be16(ra + 6) || !memcmp(c->router_ip, ip + 8, 16)) {
		memcpy(c->router_ip, ip + 8, 16);
		memcpy(c->router_mac, peer, 6);
		c->router_until = c->now_ms + (uint64_t)be16(ra + 6) * 1000;
	}

	/* Keep one stable /64 even if a router repeats or reorders its PIOs. */
	const uint8_t *current = NULL, *candidate = NULL;
	for (int off = 16; off < len; off += ra[off + 1] * 8) {
		const uint8_t *p = ra + off;
		if (p[0] != 3 || p[1] != 4 || p[2] != 64 || !(p[3] & 0x40) ||
		    p[16] == 0xff || (p[16] == 0xfe && (p[17] & 0xc0) == 0x80) ||
		    !memcmp(p + 16, (uint8_t[8]){0}, 8) ||
		    be32(p + 8) > be32(p + 4)) continue;
		if (c->ra_prefix_len && !memcmp(c->ra_prefix, p + 16, 8))
			current = p;
		else if (!candidate && be32(p + 4))
			candidate = p;
	}
	if (current && !be32(current + 4)) {
		c->ra_prefix_len = c->slaac_ready = c->dad_conflict = 0;
		c->dad_until = 0;
		c->sent_rs = 0;
		current = NULL;
	}
	if (!current && (c->ra_prefix_len || !candidate)) return;
	const uint8_t *p = current ? current : candidate;
	memcpy(c->ra_prefix, p + 16, 8);
	c->ra_prefix_len = 64;
	c->ra_lifetime = be32(p + 4);
	c->prefix_until = c->now_ms + (uint64_t)c->ra_lifetime * 1000;
}

static int handle_neighbor(struct sim_client *c, const uint8_t bssid[6],
			   const uint8_t *ip, int len, const uint8_t peer[6],
			   uint8_t *reply, int rsz)
{
	const uint8_t *icmp = ip + 40, *target = icmp + 8, *dst = ip + 24;
	int dad = !memcmp(ip + 8, (uint8_t[16]){0}, 16);
	if (ip[7] != 255 || len < 24 || target[0] == 0xff ||
	    !valid_options(icmp + 24, len - 24, dad)) return 0;
	if (icmp[0] == 135) {
		uint8_t solicited[16] = {0xff, 2, [11] = 1, 0xff};
		memcpy(solicited + 13, target + 13, 3);
		if (memcmp(dst, solicited, 16) && (dad || memcmp(dst, target, 16))) return 0;
	} else if (dad || (dst[0] == 0xff && (icmp[4] & 0x40)) ||
		   (memcmp(dst, all_nodes_ip, 16) && !our_ipv6(c, dst))) {
		return 0;
	}
	if (c->dad_until && (icmp[0] == 136 || dad) &&
	    !memcmp(target, c->ll_ready ? c->ra_prefix : c->lladdr, 8) &&
	    !memcmp(target + 8, c->eui64, 8)) {
		c->dad_conflict = 1;
		c->dad_until = 0;
		return 0;
	}
	if (icmp[0] != 135 || !our_ipv6(c, target)) return 0;
	return build_na(c, bssid, target, dad ? NULL : ip + 8, peer, reply, rsz);
}

/* l3: decrypted payload (SNAP already stripped). peer: the requester's MAC
 * (802.11 addr3 of the downlink frame). */
static int handle_plain(struct sim_client *c, const uint8_t bssid[6],
			const uint8_t *l3, int n, uint16_t etype,
			const uint8_t peer[6], uint8_t *reply, int rsz)
{
	if (peer[0] & 1 || !memcmp(peer, c->mac, 6)) return 0;
	int have_v4 = c->state == SIM_DHCP_BOUND || c->static_ip[0];
	/* ARP arrives as its own ethertype (raw ARP frame, no IP header) */
	if (etype == 0x0806) {
		if (!have_v4 || n < 28 || be16(l3) != 1 || be16(l3 + 2) != 0x0800 ||
		    l3[4] != 6 || l3[5] != 4 || be16(l3 + 6) != 1 || memcmp(peer, l3 + 8, 6))
			return 0;
		if (memcmp(l3 + 24, c->spa, 4) != 0 || !c->spa[0]) return 0;
		uint8_t rp[28];
		put16be(rp, 1); put16be(rp + 2, 0x0800);
		rp[4] = 6; rp[5] = 4;
		put16be(rp + 6, 2);            /* reply */
		memcpy(rp + 8, c->mac, 6);
		memcpy(rp + 14, c->spa, 4);
		memcpy(rp + 18, l3 + 8, 6);    /* sender MAC */
		memcpy(rp + 24, l3 + 14, 4);   /* sender IP */
		return enc_data(c->tk, c->use_gcmp, 0x4188, bssid, c->mac,
				peer, ++c->pn, 0x0806, rp, 28, reply, rsz);
	}
	if (etype == 0x86dd) {
		if (n < 48 || (l3[0] >> 4) != 6 || l3[6] != 58 || l3[8] == 0xff) return 0;
		const uint8_t *icmp = l3 + 40;
		int ilen = be16(l3 + 4);
		if (ilen < 8 || ilen > n - 40 || icmp[1] ||
		    icmpv6_cksum(l3 + 8, l3 + 24, icmp, ilen)) return 0;
		if (icmp[0] == 135 || icmp[0] == 136)
			return handle_neighbor(c, bssid, l3, ilen, peer, reply, rsz);
		if (icmp[0] == 134) {
			handle_ra(c, l3, ilen, peer);
			return 0;
		}
		if (icmp[0] == 128 && our_ipv6(c, l3 + 24) &&
		    memcmp(l3 + 8, (uint8_t[16]){0}, 16)) {
			uint8_t rp[1800];
			memcpy(rp, l3, 40);
			rp[7] = 64;
			memcpy(rp + 24, l3 + 8, 16);
			memcpy(rp + 8, l3 + 24, 16);
			memcpy(rp + 40, icmp, (size_t)ilen);
			rp[40] = 129;                 /* echo reply */
			put16be(rp + 42, 0);
			put16be(rp + 42, icmpv6_cksum(rp + 8, rp + 24, rp + 40, ilen));
			return enc_data(c->tk, c->use_gcmp, 0x4188, bssid,
					c->mac, peer, ++c->pn, 0x86dd, rp,
					40 + ilen, reply, rsz);
		}
		return 0;
	}
	if (etype != 0x0800 || n < 20) return 0;
	uint8_t ver = l3[0] >> 4;
	if (ver == 4) {
		int ihl = (l3[0] & 0xf) * 4;
		int total = be16(l3 + 2);
		if (ihl < 20 || total < ihl || n < total || (be16(l3 + 6) & 0x3fff) ||
		    fold(sum_be(l3, ihl))) return 0;
		n = total;
		if (l3[9] == 1 && have_v4 && !memcmp(l3 + 16, c->spa, 4)) {
			/* ICMP to our address: answer echo requests */
			const uint8_t *icmp = l3 + ihl;
			int ilen = n - ihl;
			if (ilen >= 8 && icmp[0] == 8 && !icmp[1] && !fold(sum_be(icmp, ilen))) {
				uint8_t rp[1800];
				memcpy(rp, l3, (size_t)ihl);
				rp[8] = 64;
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
		if (l3[9] != 17 || (have_v4 && !c->renewing) || !c->sent_discover) return 0;
		const uint8_t *udp = l3 + ihl;
		if (n - ihl < 8 + 240) return 0;
		if (be16(udp) != 67 || be16(udp + 2) != 68) return 0;
		int ulen = be16(udp + 4);
		if (ulen < 248 || ulen > n - ihl) return 0;
		if (be16(udp + 6) && fold(sum_be(l3 + 12, 8) + 17 + ulen + sum_be(udp, ulen)))
			return 0;
		const uint8_t *d = udp + 8;
		if (d[0] != 2 || d[1] != 1 || d[2] != 6 || be32(d + 236) != 0x63825363 ||
		    be32(d + 4) != c->dhcp_xid || memcmp(d + 28, c->mac, 6)) return 0;
		int olen = ulen - 248;
		const uint8_t *o = d + 240;
		uint8_t msgtype = 0, have_srv = 0, srv[4] = {0};
		uint32_t lease = 0, t1 = 0, t2 = 0;
		for (int i = 0; i < olen;) {
			if (o[i] == 0) { i++; continue; }
			if (o[i] == 255) break;
			if (i + 2 > olen) return 0;
			int l2 = o[i + 1];
			if (i + 2 + l2 > olen) return 0;
			if (o[i] == 51 && l2 == 4) lease = be32(o + i + 2);
			if (o[i] == 58 && l2 == 4) t1 = be32(o + i + 2);
			if (o[i] == 59 && l2 == 4) t2 = be32(o + i + 2);
			if (o[i] == 53 && l2 == 1) msgtype = o[i + 2];
			if (o[i] == 54 && l2 == 4) {
				memcpy(srv, o + i + 2, 4);
				have_srv = 1;
			}
			i += 2 + l2;
		}
		if (!have_srv || !srv[0] || srv[0] >= 224 || srv[0] == 127) return 0;
		if (c->got_offer && (!c->renewing || c->now_ms < c->rebind_at) &&
		    memcmp(srv, c->dhcp_server, 4)) return 0;
		if (msgtype == 6 && c->got_offer) {
			retire_lease(c);
			c->next_tx = c->now_ms + 1000;
			return 0;
		}
		if (!d[16] || d[16] >= 224 || d[16] == 127) return 0;
		if (msgtype == 2 && !c->got_offer) { /* OFFER -> REQUEST */
			memcpy(c->spa, d + 16, 4);
			memcpy(c->dhcp_server, srv, 4);
			c->got_offer = 1;
			c->next_tx = c->now_ms + 3000;
			return sim_build_dhcp(c, 1, bssid, reply, rsz);
		}
		if (msgtype == 5 && lease && c->got_offer && !memcmp(d + 16, c->spa, 4)) {
			memcpy(c->dhcp_server, srv, 4);
			memcpy(c->dhcp_peer, peer, 6);
			c->renewing = 0;
			c->lease_until = c->renew_at = c->rebind_at = 0;
			if (lease != UINT32_MAX) {
				uint64_t ms = (uint64_t)lease * 1000;
				int valid = t1 && t1 < t2 && t2 < lease;
				c->lease_until = c->now_ms + ms;
				c->renew_at = c->now_ms + (valid ? (uint64_t)t1 * 1000 : ms / 2);
				c->rebind_at = c->now_ms + (valid ? (uint64_t)t2 * 1000 : ms * 7 / 8);
			}
			transition(c, SIM_DHCP_BOUND);
		}
		return 0;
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
	int group = frame[4] & 1;
	if ((fc & 0x077f) != 0x0208 || len < hlen || memcmp(frame + 10, bssid, 6) ||
	    (!group && memcmp(frame + 4, c->mac, 6)) || (frame[22] & 15) ||
	    (qos && (frame[24] & 0x80))) return 0;
	if (fc & 0x4000) {
		if (c->state < SIM_CONNECTED) return 0;
		uint8_t plain[1800];
		uint16_t etype = 0;
		int tid = qos ? frame[24] & 15 : 0;
		int n = decrypt_data(c, frame, len, plain, sizeof(plain),
				     &etype, &c->rx_pn[group][tid]);
		if (n <= 0) return 0;
		c->rx_deadline = c->now_ms + SIM_RX_TIMEOUT_MS;
		if (!group && etype == 0x888e && !memcmp(frame + 16, bssid, 6) &&
		    n >= EAPOL_BODY && plain[1] == 3 && plain[4] == 2) {
			/* No in-place rekey support. Complete a fresh association. */
			sim_client_reset(c);
			return 0;
		}
		return handle_plain(c, bssid, plain, n, etype, frame + 16,
				    reply_buf, reply_sz);
	}
	/* The initial M1 and M3 are unprotected unicast EAPOL-Key frames. */
	if (group || memcmp(frame + 16, bssid, 6)) return 0;
	if (qos && (fc & 0x8000)) hlen += 4;
	if (len < hlen + 8 + EAPOL_BODY) return 0;
	const uint8_t *b = frame + hlen;
	int n = len - hlen;
	if (memcmp(b, "\xaa\xaa\x03\x00\x00\x00", 6) || b[6] != 0x88 || b[7] != 0x8e)
		return 0;
	return handle_eapol(c, bssid, b + 8, n - 8, reply_buf, reply_sz);
}

int sim_handle_frame(struct sim_client *c, const uint8_t bssid[6],
		     sim_suite_t suite, const char *ssid, const char *pass,
		     const uint8_t *frame, int len,
		     uint8_t *reply_buf, int reply_sz)
{
	(void)pass; /* PMK already derived in sim_client_init */
	if (len < 24) return 0;
	uint16_t fc = le16(frame);
	uint8_t type = (uint8_t)((fc >> 2) & 3);
	uint8_t stype = (uint8_t)((fc >> 4) & 0xf);
	if (type == 2)
		return handle_data(c, bssid, frame, len, reply_buf, reply_sz);
	if (type != 0 || (fc & 0x4703) || memcmp(frame + 16, bssid, 6)) return 0;
	if (memcmp(frame + 4, c->mac, 6) != 0 || memcmp(frame + 10, bssid, 6) != 0)
		return 0;
	if ((stype == 0xc || stype == 0xa) && len >= 26) {
		sim_client_reset(c);
		return 0;
	}
	if (stype == 0xb && c->state == SIM_AUTH_SENT) {
		if (len < 30) return 0;
		if (le16(frame + 24) == 0 && le16(frame + 26) == 2 &&
		    le16(frame + 28) == 0) {
			transition(c, SIM_ASSOC_SENT);
			int n = sim_build_assoc_req(c, bssid, suite, ssid, reply_buf, reply_sz);
			c->seq++;
			return n;
		}
	} else if (stype == 1 && c->state == SIM_ASSOC_SENT) {
		if (len < 30) return 0;
		if (le16(frame + 26) == 0) {
			c->aid = (uint16_t)(le16(frame + 28) & 0x3fff);
			transition(c, SIM_WAIT_M1);
		}
	}
	return 0;
}

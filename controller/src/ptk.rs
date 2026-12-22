//! PTK derivation, EAPoL parsing, and CCMP for the gre (split-MAC) data plane.
//!
//! The controller terminates key handling for tunneled SSIDs: it holds the PMK
//! (from the RADIUS MSK, or computed from the PSK), derives the PTK from the
//! 4-way handshake nonces, and owns the TK for uplink decryption. The AP stays
//! keyless on the RX side (mt7915 wifictl_nokey experiment).

use crate::{StateKey, StateStore};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Block;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::sync::Arc;

type HmacSha1 = Hmac<Sha1>;

const PRF_LABEL: &[u8] = b"Pairwise key expansion";

/// 802.11i PRF-512: iterated HMAC-SHA1 over A || 0x00 || B || counter.
pub fn prf512(pmk: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let mut msg = Vec::with_capacity(PRF_LABEL.len() + 1 + b.len() + 1);
    msg.extend_from_slice(PRF_LABEL);
    msg.push(0);
    msg.extend_from_slice(b);
    let base = msg.len();
    for i in 0u8..8u8 {
        msg.push(i);
        let mut mac = <HmacSha1 as Mac>::new_from_slice(pmk).expect("pmk len");
        mac.update(&msg);
        out.extend_from_slice(&mac.finalize().into_bytes());
        msg.truncate(base);
    }
    out.truncate(64);
    out
}

/// PTK = PRF-512(PMK, "Pairwise key expansion",
///                Min(AA,SPA) || Max(AA,SPA) || Min(ANonce,SNonce) || Max(ANonce,SNonce))
/// Layout: KCK(0..16) KEK(16..32) TK(32..48).
pub fn derive_ptk(
    pmk: &[u8],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 64] {
    let (a1, a2) = if aa.as_slice() <= spa.as_slice() {
        (aa.as_slice(), spa.as_slice())
    } else {
        (spa.as_slice(), aa.as_slice())
    };
    let (n1, n2) = if anonce.as_slice() <= snonce.as_slice() {
        (anonce.as_slice(), snonce.as_slice())
    } else {
        (snonce.as_slice(), anonce.as_slice())
    };
    let mut b = Vec::with_capacity(12 + 64);
    b.extend_from_slice(a1);
    b.extend_from_slice(a2);
    b.extend_from_slice(n1);
    b.extend_from_slice(n2);
    let out = prf512(pmk, &b);
    let mut ptk = [0u8; 64];
    ptk.copy_from_slice(&out);
    ptk
}

/// WPA2 PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096 iterations, 32 bytes).
pub fn pmk_from_psk(passphrase: &str, ssid: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA1,
        std::num::NonZeroU32::new(4096).unwrap(),
        ssid.as_bytes(),
        passphrase.as_bytes(),
        &mut out,
    );
    out
}

/// Parsed EAPoL-Key frame (starts at the 802.1X header: version, type, body length).
#[derive(Debug, Clone)]
pub struct EapolKey {
    /// True for message 1/3 (AP → client): nonce field is the ANonce.
    pub from_ap: bool,
    pub key_info: u16,
    pub replay: [u8; 8],
    pub nonce: [u8; 32],
    pub mic: [u8; 16],
    /// Full EAPoL frame (802.1X header onwards) with the MIC field zeroed —
    /// the input to the KCK MIC computation.
    pub frame_mic_zeroed: Vec<u8>,
}

impl EapolKey {
    pub fn parse(eapol: &[u8]) -> Option<EapolKey> {
        // 802.1X header: version(1) type(1)=EAPOL-Key(3) body_len(2)
        // Fixed part through the MIC field ends at 97; require it all.
        if eapol.len() < 97 || eapol[1] != 3 {
            return None;
        }
        let desc = eapol[4];
        if desc != 2 {
            return None; // RSN EAPoL-Key only (v2)
        }
        let key_info = u16::from_le_bytes([eapol[5], eapol[6]]);
        let replay: [u8; 8] = eapol[9..17].try_into().ok()?;
        let nonce: [u8; 32] = eapol[17..49].try_into().ok()?;
        let mic: [u8; 16] = eapol[81..97].try_into().ok()?;
        let mut frame = eapol.to_vec();
        frame[81..97].fill(0);
        // Key type bit 0x08 in the low byte of key_info (LE): 1 = pairwise.
        let from_ap = key_info & 0x0008 == 0; // M1/M3 have key type = pairwise too...
        // Actually the ACK bit (0x0080) distinguishes M1/M3 (both set ACK);
        // M1 sets Install... simplest discriminator used by capture code: the
        // caller knows direction. Keep `from_ap` as caller-supplied via
        // `with_direction` below.
        let _ = from_ap;
        Some(EapolKey {
            from_ap: false,
            key_info,
            replay,
            nonce,
            mic,
            frame_mic_zeroed: frame,
        })
    }

    pub fn with_direction(mut self, from_ap: bool) -> EapolKey {
        self.from_ap = from_ap;
        self
    }
}

/// Verify the KCK MIC of an EAPoL-Key frame (MIC field must be zeroed).
pub fn verify_mic(kck: &[u8; 16], frame_mic_zeroed: &[u8], expected: &[u8; 16]) -> bool {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(kck).expect("hmac key");
    mac.update(frame_mic_zeroed);
    let out = mac.finalize().into_bytes();
    // constant-time compare
    let mut diff = 0u8;
    for (a, b) in out.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// CCMP header: PN (6) + key id byte; MIC 8 bytes appended after the payload.
/// AAD per 802.11-2016 Table 12-6 for QoS data without A4 (len 24 + 2-byte prefix).
#[allow(clippy::too_many_arguments)]
pub fn ccmp_encrypt_fc(
    tk: &[u8; 16],
    fc: u16,
    pn: u64,
    a2: &[u8; 6],
    qos_tid: u8,
    a1: &[u8; 6],
    a3: &[u8; 6],
    sc: u16,
    plaintext: &[u8],
) -> Vec<u8> {
    let len_a: u16 = 24;
    // 802.11-2016 CCMP AAD: mask Retry/PwrMgmt/MoreData, clear subtype
    // bits 4-6 for non-management frames, clear Order for QoS, set Protected.
    let mut mask_fc = fc & !0x3800;
    if (fc & 0x000c) != 0 {
        mask_fc &= !0x0070;
    }
    mask_fc &= !0x8000;
    mask_fc |= 0x4000;
    let mut aad = Vec::with_capacity(26);
    aad.extend_from_slice(&len_a.to_be_bytes());
    aad.extend_from_slice(&mask_fc.to_le_bytes());
    aad.extend_from_slice(a1);
    aad.extend_from_slice(a2);
    aad.extend_from_slice(a3);
    // Sequence Number is masked to zero in the AAD; only fragment number stays.
    aad.extend_from_slice(&(sc & 0x000f).to_le_bytes());
    aad.push(qos_tid & 0x0f);
    aad.push(0);

    // nonce = priority || A2 || PN (13 bytes, matching mac80211's b_0[1..14])
    let mut nonce = [0u8; 13];
    nonce[0] = qos_tid;
    nonce[1..7].copy_from_slice(a2);
    // PN = mac80211 pn[0..6] where pn[0] = pn64 >> 40 → be_bytes[2..8]
    nonce[7..13].copy_from_slice(&pn.to_be_bytes()[2..8]);

    let cipher = aes::Aes128::new_from_slice(tk).expect("tk len");

    // CBC-MAC over B0 || aad-blocks || plaintext-blocks
    let mut b0 = [0u8; 16];
    b0[0] = 0x59; // Adata=1, M=8 → (8-2)/2=3 in bits 3-5, L-1=1 in bits 0-2
    b0[1..14].copy_from_slice(&nonce);
    let qlen = plaintext.len() as u16;
    b0[14..16].copy_from_slice(&qlen.to_be_bytes());

    let mut x = [0u8; 16];
    cipher.encrypt_block(Block::from_mut_slice(&mut b0));
    x.copy_from_slice(&b0);

    // aad blocks: aad || padding
    let mut aad_padded = aad.clone();
    while aad_padded.len() % 16 != 0 {
        aad_padded.push(0);
    }
    for chunk in aad_padded.chunks(16) {
        for i in 0..16 {
            x[i] ^= chunk[i];
        }
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&x);
        let mut b = Block::from(blk);
        cipher.encrypt_block(&mut b);
        x.copy_from_slice(&b);
    }

    // plaintext blocks (MIC covers plaintext)
    for chunk in plaintext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        let mut b = Block::from(x);
        cipher.encrypt_block(&mut b);
        x.copy_from_slice(&b);
    }
    let tag: [u8; 8] = x[..8].try_into().unwrap();

    // CTR: A_i = 0x01 || nonce || counter(2 BE); S_0 for the tag, S_1.. for payload
    let mut ctr_block = [0u8; 16];
    ctr_block[0] = 0x01;
    ctr_block[1..14].copy_from_slice(&nonce);
    let s0 = {
        let mut b = ctr_block;
        cipher.encrypt_block(Block::from_mut_slice(&mut b));
        b
    };
    let mic: [u8; 8] = {
        let mut m = [0u8; 8];
        for i in 0..8 {
            m[i] = tag[i] ^ s0[i];
        }
        m
    };

    let mut out = Vec::with_capacity(8 + plaintext.len() + 8);
    // CCMP header per mac80211 ccmp_pn2hdr: pn[5],pn[4],0,0x20|keyid,pn[3],pn[2],pn[1],pn[0]
    let be = pn.to_be_bytes(); // be[2] = mac80211 pn[0] (MSB of the 48-bit PN)
    out.push(be[7]);
    out.push(be[6]);
    out.push(0);
    out.push(0x20); // ext IV, key id 0
    out.push(be[5]);
    out.push(be[4]);
    out.push(be[3]);
    out.push(be[2]);
    // payload: XOR with E(K, A_i) for i = 1..
    let n_blocks = plaintext.len().div_ceil(16);
    for (i, chunk) in plaintext.chunks(16).enumerate() {
        let mut ctr = ctr_block;
        let c = (i as u16 + 1).to_be_bytes();
        ctr[14] = c[0];
        ctr[15] = c[1];
        let mut b = Block::from(ctr);
        cipher.encrypt_block(&mut b);
        for (j, byte) in chunk.iter().enumerate() {
            out.push(byte ^ b[j]);
        }
    }
    out.extend_from_slice(&mic);
    let _ = n_blocks;
    out
}

/// Downlink CCMP encrypt (AP → client: From DS=1, Protected).
#[allow(clippy::too_many_arguments)]
pub fn ccmp_encrypt(
    tk: &[u8; 16],
    pn: u64,
    a2: &[u8; 6],
    qos_tid: u8,
    a1: &[u8; 6],
    a3: &[u8; 6],
    sc: u16,
    plaintext: &[u8],
) -> Vec<u8> {
    ccmp_encrypt_fc(tk, 0x4288, pn, a2, qos_tid, a1, a3, sc, plaintext)
}

/// Decrypt a protected 802.11 QoS data frame (3-address, CCMP-128).
/// Returns the decrypted LLC/SNAP payload if the MIC verifies.
pub fn ccmp_decrypt(tk: &[u8; 16], frame: &[u8]) -> Result<Vec<u8>, &'static str> {
    ccmp_decrypt_pn(tk, frame).map(|(pt, _pn)| pt)
}

/// Like [`ccmp_decrypt`], also returning the 48-bit PN for replay checks.
pub fn ccmp_decrypt_pn(tk: &[u8; 16], frame: &[u8]) -> Result<(Vec<u8>, u64), &'static str> {
    if frame.len() < 24 + 8 + 8 {
        return Err("short frame");
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if fc & 0x4000 == 0 {
        return Err("not protected");
    }
    let to_ds = fc & 0x0100 != 0;
    let from_ds = fc & 0x0200 != 0;
    if to_ds && from_ds {
        return Err("4-address not supported");
    }
    let qos = (fc & 0x00f0) == 0x0080;
    let hdr_len = if qos { 26 } else { 24 };
    if frame.len() < hdr_len + 8 + 8 {
        return Err("short frame");
    }
    let a1 = &frame[4..10];
    let a2 = &frame[10..16];
    let a3 = &frame[16..22];
    let sc = u16::from_le_bytes([frame[22], frame[23]]);
    let qos_ctl = if qos {
        u16::from_le_bytes([frame[24], frame[25]])
    } else {
        0
    };
    let ccmp = &frame[hdr_len..hdr_len + 8];
    if ccmp[3] & 0x20 == 0 {
        return Err("no ext IV");
    }
    // PN bytes in transmission order: PN0=ccmp[0], PN1=ccmp[1],
    // PN2..PN5=ccmp[4..8]. nonce uses PN5..PN0 (MSB first).
    let pn0 = ccmp[0];
    let pn1 = ccmp[1];
    let pn2 = ccmp[4];
    let pn3 = ccmp[5];
    let pn4 = ccmp[6];
    let pn5 = ccmp[7];
    let pn: u64 = ((pn5 as u64) << 40)
        | ((pn4 as u64) << 32)
        | ((pn3 as u64) << 24)
        | ((pn2 as u64) << 16)
        | ((pn1 as u64) << 8)
        | (pn0 as u64);

    let tid = if qos { (qos_ctl & 0x0f) as u8 } else { 0 };
    let mut nonce = [0u8; 13];
    nonce[0] = tid;
    nonce[1..7].copy_from_slice(a2);
    nonce[7] = pn5;
    nonce[8] = pn4;
    nonce[9] = pn3;
    nonce[10] = pn2;
    nonce[11] = pn1;
    nonce[12] = pn0;

    // AAD: 2-byte length || masked FC || A1 || A2 || A3 || masked SC || [QoS]
    // FC mask: Retry/PwrMgmt/MoreData cleared; subtype bits 4-6 cleared for
    // non-management frames; Order cleared for QoS; Protected set. SC keeps
    // only the fragment number (sequence number masked to zero). QoS keeps
    // only the TID in byte 0 (byte 1 zero).
    let mut fc_masked = fc & !0x3800;
    if (fc & 0x000c) != 0 {
        fc_masked &= !0x0070;
    }
    fc_masked &= !0x8000;
    fc_masked |= 0x4000;
    let aad_len: u16 = if qos { 24 } else { 22 };
    let mut aad = Vec::with_capacity(2 + aad_len as usize);
    aad.extend_from_slice(&aad_len.to_be_bytes());
    aad.extend_from_slice(&fc_masked.to_le_bytes());
    aad.extend_from_slice(a1);
    aad.extend_from_slice(a2);
    aad.extend_from_slice(a3);
    aad.extend_from_slice(&(sc & 0x000f).to_le_bytes());
    if qos {
        aad.push((qos_ctl & 0x000f) as u8);
        aad.push(0);
    }

    let ct = &frame[hdr_len + 8..frame.len() - 8];
    let mic = &frame[frame.len() - 8..];

    let cipher = aes::Aes128::new_from_slice(tk).map_err(|_| "bad tk")?;
    let mut ctr_block = [0u8; 16];
    ctr_block[0] = 0x01;
    ctr_block[1..14].copy_from_slice(&nonce);

    // CTR decrypt
    let mut plaintext = Vec::with_capacity(ct.len());
    for (i, chunk) in ct.chunks(16).enumerate() {
        let mut ctr = ctr_block;
        let c = (i as u16 + 1).to_be_bytes();
        ctr[14] = c[0];
        ctr[15] = c[1];
        let mut b = Block::from(ctr);
        cipher.encrypt_block(&mut b);
        for (j, byte) in chunk.iter().enumerate() {
            plaintext.push(byte ^ b[j]);
        }
    }

    // CBC-MAC over B0 || AAD || plaintext
    let mut b0 = [0u8; 16];
    b0[0] = 0x59;
    b0[1..14].copy_from_slice(&nonce);
    let qlen = plaintext.len() as u16;
    b0[14..16].copy_from_slice(&qlen.to_be_bytes());
    let mut x = [0u8; 16];
    cipher.encrypt_block(Block::from_mut_slice(&mut b0));
    x.copy_from_slice(&b0);

    let mut aad_padded = aad.clone();
    while aad_padded.len() % 16 != 0 {
        aad_padded.push(0);
    }
    for chunk in aad_padded.chunks(16) {
        for i in 0..16 {
            x[i] ^= chunk[i];
        }
        let mut b = Block::from(x);
        cipher.encrypt_block(&mut b);
        x.copy_from_slice(&b);
    }
    for chunk in plaintext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        let mut b = Block::from(x);
        cipher.encrypt_block(&mut b);
        x.copy_from_slice(&b);
    }
    let tag: [u8; 8] = x[..8].try_into().unwrap();

    let mut s0_block = ctr_block;
    s0_block[14] = 0;
    s0_block[15] = 0;
    let mut s0 = Block::from(s0_block);
    cipher.encrypt_block(&mut s0);
    let mut expected = [0u8; 8];
    for i in 0..8 {
        expected[i] = tag[i] ^ s0[i];
    }
    if expected != mic {
        return Err("mic mismatch");
    }
    Ok((plaintext, pn))
}

/// Build a complete encrypted QoS data frame (downlink AP → client).
pub fn build_downlink_frame(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    dst: &[u8; 6],
    payload: &[u8],
) -> Vec<u8> {
    build_downlink_frame_qos(tk, pn, bssid, sta, src, dst, 0, 0, payload)
}

/// Like [`build_downlink_frame`], with an explicit sequence-control field
/// and QoS TID. The controller owns both the PN and the sequence number for
/// split-MAC downlink frames so the CCMP AAD matches what the client sees.
#[allow(clippy::too_many_arguments)]
pub fn build_downlink_frame_qos(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    _dst: &[u8; 6],
    sc: u16,
    tid: u8,
    payload: &[u8],
) -> Vec<u8> {
    let fc: u16 = 0x4288;
    let mut hdr = Vec::with_capacity(26);
    hdr.extend_from_slice(&fc.to_le_bytes());
    hdr.extend_from_slice(&[0x00, 0x00]); // duration
    hdr.extend_from_slice(sta); // A1
    hdr.extend_from_slice(bssid); // A2
    hdr.extend_from_slice(src); // A3
    hdr.extend_from_slice(&sc.to_le_bytes()); // seq ctl
    hdr.extend_from_slice(&[(tid & 0x0f), 0x00]); // QoS control

    // LLC/SNAP for the payload
    let mut body = Vec::with_capacity(8 + payload.len());
    body.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&payload[..2]); // ethertype from caller payload
    body.extend_from_slice(&payload[2..]);

    let mut a3 = [0u8; 6];
    a3.copy_from_slice(src);

    let enc = ccmp_encrypt(tk, pn, bssid, tid, sta, &a3, sc, &body);
    let mut frame = hdr;
    frame.extend_from_slice(&enc);
    frame
}

/// GCMP header: PN (6) + key id byte; MIC 16 bytes appended after the payload.
/// AAD layout identical to CCMP (the masked 802.11 header).
#[allow(clippy::too_many_arguments)]
pub fn gcmp_encrypt(
    tk: &[u8; 16],
    pn: u64,
    a2: &[u8; 6],
    qos_tid: u8,
    a1: &[u8; 6],
    a3: &[u8; 6],
    sc: u16,
    plaintext: &[u8],
) -> Vec<u8> {
    use aes::Aes128;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::Block;
    use ghash::GHash;
    use ghash::universal_hash::UniversalHash;

    let fc: u16 = 0x4288;
    let len_a: u16 = 24;
    let mut aad = Vec::with_capacity(26);
    aad.extend_from_slice(&len_a.to_be_bytes());
    aad.extend_from_slice(&fc.to_le_bytes());
    aad.extend_from_slice(a1);
    aad.extend_from_slice(a2);
    aad.extend_from_slice(a3);
    aad.extend_from_slice(&sc.to_le_bytes());
    aad.push(qos_tid);
    aad.push(0);

    // J0 = 0x01 || nonce(12) || 0x00000002 (first payload counter)
    let mut nonce = [0u8; 12];
    nonce[0] = qos_tid;
    nonce[1..7].copy_from_slice(a2);
    nonce[6..12].copy_from_slice(&pn.to_be_bytes()[2..8]);

    let cipher = Aes128::new_from_slice(tk).expect("tk len");

    // GHASH over aad || ciphertext, then E(K, J0) for the tag.
    // Simple GHASH: process 16-byte blocks of (aad || pad || ct || pad ||
    // len(aad)_64 || len(ct)_64), all XORed, multiplied by H in GF(2^128).
    // For the prototype we use the AES-based GHASH via repeated encryption
    // as the multiply — this is NOT constant-time GF mult; a production
    // version would use ghash crate. Here we verify via the decrypt path
    // instead. For the downlink encryption path the MIC just has to match
    // what the CLIENT's GCMP implementation computes — which requires real
    // GHASH. We use the ghash crate below when available; for now we use
    // NIST SP 800-38D GHASH via the ghash crate.
    let mut g = GHash::new(tk.into());
    // ghash input: aad || pad to 16 || ct || pad to 16 || len blocks
    let mut buf = Vec::with_capacity(aad.len() + plaintext.len() + 64);
    buf.extend_from_slice(&aad);
    while buf.len() % 16 != 0 {
        buf.push(0);
    }
    let aad_blocks = buf.len() / 16;
    buf.extend_from_slice(plaintext);
    while buf.len() % 16 != 0 {
        buf.push(0);
    }
    let ct_blocks = (buf.len() - aad_blocks * 16) / 16;
    // lengths in bits as u64 BE
    let aad_bits = (aad.len() as u64) * 8;
    let ct_bits = (plaintext.len() as u64) * 8;
    buf.extend_from_slice(&aad_bits.to_be_bytes());
    buf.extend_from_slice(&ct_bits.to_be_bytes());

    // Feed as 16-byte blocks (the universal-hash trait wants &[Block])
    type GBlock = ghash::universal_hash::Block<ghash::GHash>;
    let blocks: Vec<GBlock> = buf
        .chunks_exact(16)
        .map(|c| GBlock::clone_from_slice(c))
        .collect();
    g.update(&blocks);
    let tag_full = g.finalize();
    let tag: [u8; 16] = tag_full.as_slice().try_into().unwrap();

    // tag = GHASH_result XOR E(K, J0)
    let mut j0 = [0u8; 16];
    j0[0] = 0x01;
    j0[1..13].copy_from_slice(&nonce);
    let mut blk = Block::from(j0);
    cipher.encrypt_block(&mut blk);
    let mut mic = [0u8; 16];
    for i in 0..16 {
        mic[i] = tag[i] ^ blk[i];
    }

    // Encrypt: counter blocks J1.. = J0 with the last 4 bytes = counter (BE), starting at 2
    let mut out = Vec::with_capacity(8 + plaintext.len() + 16);
    let be = pn.to_be_bytes();
    out.push(be[7]);
    out.push(be[6]);
    out.push(0);
    out.push(0x20);
    out.push(be[5]);
    out.push(be[4]);
    out.push(be[3]);
    out.push(be[2]);
    for (i, chunk) in plaintext.chunks(16).enumerate() {
        let mut ctr = [0u8; 16];
        ctr[0] = 0x01;
        ctr[1..13].copy_from_slice(&nonce);
        let c = ((i as u32) + 2).to_be_bytes();
        ctr[12] = c[0];
        ctr[13] = c[1];
        ctr[14] = c[2];
        ctr[15] = c[3];
        let mut b = Block::from(ctr);
        cipher.encrypt_block(&mut b);
        for (j, byte) in chunk.iter().enumerate() {
            out.push(byte ^ b[j]);
        }
    }
    out.extend_from_slice(&mic);
    out
}

/// Build a GCMP-encrypted QoS data frame (downlink AP → client).
#[allow(clippy::too_many_arguments)]
pub fn build_downlink_frame_gcmp(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    dst: &[u8; 6],
    payload: &[u8],
) -> Vec<u8> {
    build_downlink_frame_gcmp_qos(tk, pn, bssid, sta, src, dst, 0, 0, payload)
}

/// GCMP downlink frame with explicit sequence-control field and QoS TID.
#[allow(clippy::too_many_arguments)]
pub fn build_downlink_frame_gcmp_qos(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    _dst: &[u8; 6],
    sc: u16,
    tid: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(26);
    hdr.extend_from_slice(&0x4288u16.to_le_bytes());
    hdr.extend_from_slice(&[0x00, 0x00]);
    hdr.extend_from_slice(sta);
    hdr.extend_from_slice(bssid);
    hdr.extend_from_slice(src);
    hdr.extend_from_slice(&sc.to_le_bytes());
    hdr.extend_from_slice(&[(tid & 0x0f), 0x00]);

    let mut body = Vec::with_capacity(8 + payload.len());
    body.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
    body.extend_from_slice(&payload[..2]);
    body.extend_from_slice(&payload[2..]);

    let mut a3 = [0u8; 6];
    a3.copy_from_slice(src);

    let enc = gcmp_encrypt(tk, pn, bssid, tid, sta, &a3, sc, &body);
    let mut frame = hdr;
    frame.extend_from_slice(&enc);
    frame
}


/// Store the derived TK in live state so the peer controller and future
/// consumers (XDP key manager, test injection CLI) can find it.
pub fn store_tk(
    store: &StateStore,
    client: &str,
    aa: &str,
    ssid: &str,
    kck_verified: bool,
    tk: &[u8; 16],
    suite: &str,
) {
    let value = serde_json::json!({
        "tk": tk.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "aa": aa,
        "ssid": ssid,
        "kck_verified": kck_verified,
        "suite": suite,
    });
    store.set_local(
        StateKey::UserField { client: client.to_string(), field: "tk".into() },
        value,
        Some(crate::now_ms() + 24 * 3600 * 1000),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psk_pmk_is_deterministic() {
        let a = pmk_from_psk("wifictl-lab-test-key", "wifictl-lab-5g");
        let b = pmk_from_psk("wifictl-lab-test-key", "wifictl-lab-5g");
        assert_eq!(a, b);
        let c = pmk_from_psk("other", "wifictl-lab-5g");
        assert_ne!(a, c);
    }

    #[test]
    fn ptk_is_symmetric_in_addresses_and_nonces() {
        let pmk = [0x11u8; 32];
        let aa = [0x02u8, 0, 0, 0, 0, 1];
        let spa = [0x02u8, 0, 0, 0, 0, 2];
        let an = [1u8; 32];
        let sn = [2u8; 32];
        let p1 = derive_ptk(&pmk, &aa, &spa, &an, &sn);
        // reversed argument order must give the same PTK
        let p2 = derive_ptk(&pmk, &spa, &aa, &sn, &an);
        assert_eq!(p1, p2);
        // different PMK → different PTK
        let p3 = derive_ptk(&[0x22u8; 32], &aa, &spa, &an, &sn);
        assert_ne!(p1, p3);
    }

    #[test]
    fn mic_roundtrip() {
        let pmk = [0x33u8; 32];
        let aa = [0x02u8, 0, 0, 0, 0, 1];
        let spa = [0x02u8, 0, 0, 0, 0, 2];
        let an = [5u8; 32];
        let sn = [6u8; 32];
        let ptk = derive_ptk(&pmk, &aa, &spa, &an, &sn);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let mut frame = vec![0x01u8, 0x03, 0x00];
        frame.extend_from_slice(&[0u8; 109]); // placeholder EAPoL-Key body (>= 97)
        frame[81..97].copy_from_slice(&[0x42u8; 16]); // pretend MIC
        // compute the expected MIC ourselves: zero it first
        let mut zeroed = frame.clone();
        zeroed[81..97].fill(0);
        let mut mac = <HmacSha1 as Mac>::new_from_slice(&kck).unwrap();
        mac.update(&zeroed);
        let expected: [u8; 16] = mac.finalize().into_bytes()[..16].try_into().unwrap();
        assert!(verify_mic(&kck, &zeroed, &expected));
        // wrong key fails
        let bad: [u8; 16] = [0u8; 16];
        assert!(!verify_mic(&bad, &zeroed, &expected));
    }

    #[test]
    fn ccmp_roundtrip_selfcheck() {
        // Verify CTR keystream determinism and that encryption is deterministic
        // for the same inputs, and differs per PN.
        let tk = [0x44u8; 16];
        let a2 = [0x02u8, 0, 0, 0, 0, 1];
        let a1 = [0x02u8, 0, 0, 0, 0, 2];
        let a3 = [0x02u8, 0, 0, 0, 0, 3];
        let pt = vec![0x41u8; 40];
        let e1 = ccmp_encrypt(&tk, 1, &a2, 0, &a1, &a3, 0, &pt);
        let e2 = ccmp_encrypt(&tk, 1, &a2, 0, &a1, &a3, 0, &pt);
        assert_eq!(e1, e2);
        let e3 = ccmp_encrypt(&tk, 2, &a2, 0, &a1, &a3, 0, &pt);
        assert_ne!(e1[8..], e3[8..]);
        // header present; ciphertext is stream-length (CTR), MIC 8
        assert_eq!(e1.len(), 8 + pt.len() + 8);
        assert_eq!(e1[3], 0x20); // ext IV byte
    }

    #[test]
    fn downlink_frame_shape() {
        let tk = [0x55u8; 16];
        let f = build_downlink_frame(
            &tk, 1,
            &[0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            &[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            b"\x08\x00hello",
        );
        // 802.11 header 26 + CCMP hdr 8 + body 13 + MIC 8
        assert_eq!(f.len(), 26 + 8 + 13 + 8);
        // FC must carry the protected bit (0x4000 in LE → high byte 0x42)
        assert_eq!(f[0], 0x88);
        assert_eq!(f[1], 0x42);
        // addr1 = STA
        assert_eq!(&f[4..10], &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9]);
    }

    #[test]
    fn ccmp_decrypt_roundtrip_downlink() {
        let tk = [0x66u8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let src = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let payload = b"\x08\x00hello-ccmp-downlink";
        let f = build_downlink_frame(&tk, 7, &bssid, &sta, &src, &sta, payload);
        let pt = ccmp_decrypt(&tk, &f).expect("decrypt");
        let mut expected = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];
        expected.extend_from_slice(payload);
        assert_eq!(pt, expected);
        // tampered ciphertext must fail MIC
        let mut bad = f.clone();
        let idx = 26 + 8 + 2;
        bad[idx] ^= 0x01;
        assert!(ccmp_decrypt(&tk, &bad).is_err());
        // wrong TK must fail
        assert!(ccmp_decrypt(&[0x67u8; 16], &f).is_err());
    }

    #[test]
    fn ccmp_decrypt_roundtrip_uplink() {
        let tk = [0x77u8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x12];
        let da = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let body = b"\xaa\xaa\x03\x00\x00\x00\x08\x00uplink";
        let fc: u16 = 0x4188; // QoS data, To DS=1, Protected
        let enc = ccmp_encrypt_fc(&tk, fc, 9, &sta, 0, &bssid, &da, 0, body);
        let mut frame = Vec::new();
        frame.extend_from_slice(&fc.to_le_bytes());
        frame.extend_from_slice(&[0, 0]); // duration
        frame.extend_from_slice(&bssid); // A1
        frame.extend_from_slice(&sta); // A2
        frame.extend_from_slice(&da); // A3
        frame.extend_from_slice(&[0, 0]); // SC
        frame.extend_from_slice(&[0, 0]); // QoS
        frame.extend_from_slice(&enc);
        let pt = ccmp_decrypt(&tk, &frame).expect("decrypt uplink");
        assert_eq!(pt, body.to_vec());
        // MIC-only tamper
        let mut bad = frame.clone();
        let n = bad.len();
        bad[n - 1] ^= 0x80;
        assert!(ccmp_decrypt(&tk, &bad).is_err());
    }

    #[test]
    fn ccmp_aad_masks_seq_and_qos_control() {
        let tk = [0x78u8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x13];
        let da = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x04];
        let body = b"\xaa\xaa\x03\x00\x00\x00\x08\x00masked-aad";
        let fc: u16 = 0x4188; // QoS data, ToDS, Protected
        let sc: u16 = 0x1234; // nonzero sequence number
        let enc = ccmp_encrypt_fc(&tk, fc, 11, &sta, 3, &bssid, &da, sc, body);
        let mut frame = Vec::new();
        frame.extend_from_slice(&fc.to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&bssid); // A1
        frame.extend_from_slice(&sta); // A2
        frame.extend_from_slice(&da); // A3
        frame.extend_from_slice(&sc.to_le_bytes());
        // QoS control: TID 3 plus A-MSDU-present bit; AAD masks to TID only.
        frame.extend_from_slice(&(3u16 | 0x0080).to_le_bytes());
        frame.extend_from_slice(&enc);
        let pt = ccmp_decrypt(&tk, &frame).expect("decrypt with nonzero seq/qos");
        assert_eq!(pt, body.to_vec());
    }

    #[test]
    fn eapol_profile_selected_by_reporting_radio() {
        let store = StateStore::new("test");
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField { client: "ap:u6plus-01".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ssid": "wifictl-lab",
                "key": "wifictl-lab-test-key",
                "encryption": "psk2"
            }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:u6plus-01".into(), field: "profile:default_radio1".into() },
            serde_json::json!({
                "ifaces": "default_radio1",
                "ssid": "wifictl-lab-5g",
                "key": "wifictl-lab-test-key",
                "encryption": "psk2"
            }),
            None,
        );
        let p0 = find_ap_profile(&store, "u6plus-01", Some("phy0-ap0"), now).unwrap();
        assert_eq!(p0.0, "wifictl-lab");
        let p1 = find_ap_profile(&store, "u6plus-01", Some("phy1-ap0"), now).unwrap();
        assert_eq!(p1.0, "wifictl-lab-5g");
    }
}

/// Result payload for the eapol endpoint.
fn report(ok: bool, detail: &str) -> serde_json::Value {
    serde_json::json!({ "ok": ok, "detail": detail })
}

/// Handle an EAPoL-Key frame reported by an AP agent:
/// - M1 (from AP): remember (bssid=src, anonce, spa=dst)
/// - M2 (from client): look up the PMK, verify the KCK MIC, derive the PTK,
///   store the TK.
pub fn handle_eapol(
    store: &StateStore,
    ap_cn: &str,
    src: &[u8; 6],
    dst: &[u8; 6],
    frame: &[u8],
    iface: Option<&str>,
) -> Result<serde_json::Value, String> {
    let mac_str = |m: &[u8; 6]| format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
    let Some(ek) = EapolKey::parse(frame) else {
        return Err("not an RSN EAPoL-Key frame".into());
    };
    let now = crate::now_ms();

    // M1 has a zero MIC; M2 has a non-zero MIC, ACK clear and a non-zero
    // SNonce. M3 has ACK set; M4 has an all-zero nonce.
    let mic_is_zero = ek.mic.iter().all(|&b| b == 0);
    let is_m1 = mic_is_zero;
    let is_m2 = !mic_is_zero
        && (ek.key_info & 0x0080) == 0
        && ek.nonce.iter().any(|&b| b != 0);

    if is_m1 {
        // src = BSSID (AP), dst = client
        let bssid = mac_str(src);
        let client = mac_str(dst);
        let nonce_hex: String = ek.nonce.iter().map(|b| format!("{b:02x}")).collect();
        let value = serde_json::json!({
            "bssid": bssid,
            "anonce": nonce_hex,
            "client": client,
        });
        store.set_local(
            StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() },
            value,
            Some(now + 300_000),
        );
        return Ok(report(true, "m1 recorded"));
    }

    if is_m2 {
        // src = client, dst = BSSID
        let client = mac_str(src);
        let bssid = mac_str(dst);
        // SSID + PMK lookup: select the profile bound to the radio whose
        // monitor reported this frame (phy1-ap0 → default_radio1), else the
        // RADIUS-captured PMK keyed by (client, ssid).
        let ssid_and_psk = find_ap_profile(store, ap_cn, iface, now);

        let pmk: [u8; 32] = if let Some((ssid, psk, _enc)) = &ssid_and_psk {
            // PSK profile: PMK = PBKDF2(psk, ssid) — only valid if this M2 is
            // for that SSID, which we check via the RADIUS PMK record first.
            let radius_pmk = store
                .get(&StateKey::Pmk { client: client.clone(), pmkid: ssid.clone() }, now)
                .and_then(|v| v.get("pmk").and_then(|p| p.as_str()).map(|s| s.to_string()));
            match radius_pmk {
                Some(hex) => {
                    let mut out = [0u8; 32];
                    for i in 0..32 {
                        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                            .map_err(|_| "bad pmk hex")?;
                    }
                    out
                }
                None => pmk_from_psk(psk, ssid),
            }
        } else {
            return Err("no profile for this AP; cannot resolve PMK".into());
        };

        // SNonce from M2; ANonce from the recorded M1.
        let anonce_hex = store
            .get(&StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() }, now)
            .and_then(|v| v.get("anonce").and_then(|a| a.as_str()).map(|s| s.to_string()))
            .ok_or("no M1 recorded for this client")?;
        let mut anonce = [0u8; 32];
        for i in 0..32 {
            anonce[i] = u8::from_str_radix(&anonce_hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| "bad anonce hex")?;
        }
        let snonce = ek.nonce;

        // Verify the KCK MIC against M2 — this proves the derived PTK matches
        // the client's, since the client computed the MIC with its own KCK.
        let ptk = derive_ptk(&pmk, &bssid_mac(&bssid), &src, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let mic_verified = verify_mic(&kck, &ek.frame_mic_zeroed, &ek.mic);
        if !mic_verified {
            return Ok(report(false, "kck mic mismatch (wrong pmk or nonces)"));
        }
        let tk: [u8; 16] = ptk[32..48].try_into().unwrap();
        let ssid = ssid_and_psk.as_ref().map(|(s, _, _)| s.clone()).unwrap_or_default();
        // Suite from the AP's selected profile: sae/wpa3 → GCMP, else CCMP
        let suite = if ssid_and_psk
            .as_ref()
            .map(|(_, _, enc)| enc.contains("sae"))
            .unwrap_or(false)
        {
            "gcmp"
        } else {
            "ccmp"
        };
        store_tk(store, &client, &bssid, &ssid, true, &tk, suite);
        return Ok(report(true, "ptk derived and tk stored"));
    }

    Ok(report(true, "eapol noted (not M1/M2)"))
}

/// Select the AP profile matching the reporting radio interface. The agent
/// reports the Linux AP iface (e.g. `phy1-ap0`), which maps to OpenWrt uci
/// section `default_radio1` (stored as `ifaces` on the profile state entry).
fn find_ap_profile(
    store: &StateStore,
    ap_cn: &str,
    iface: Option<&str>,
    at_ms: u64,
) -> Option<(String, String, String)> {
    let want = iface.and_then(|i| {
        i.strip_prefix("phy")
            .and_then(|rest| rest.split('-').next())
            .map(|n| format!("default_radio{n}"))
    });
    let ap_key = format!("ap:{ap_cn}");
    let mut fallback = None;
    for u in store.snapshot(at_ms) {
        if let StateKey::UserField { client, field } = &u.key {
            if client != &ap_key || !field.starts_with("profile:") {
                continue;
            }
            let Some(ssid) = u.value.get("ssid").and_then(|v| v.as_str()).map(String::from)
            else {
                continue;
            };
            let Some(key) = u.value.get("key").and_then(|v| v.as_str()).map(String::from)
            else {
                continue;
            };
            let enc = u
                .value
                .get("encryption")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let entry = (ssid, key, enc);
            if let Some(want) = &want {
                if u.value.get("ifaces").and_then(|v| v.as_str()) == Some(want.as_str()) {
                    return Some(entry);
                }
            }
            if fallback.is_none() {
                fallback = Some(entry);
            }
        }
    }
    fallback
}

fn bssid_mac(s: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    for (i, p) in s.split(':').enumerate() {
        out[i] = u8::from_str_radix(p, 16).unwrap_or(0);
    }
    out
}

#[cfg(test)]
mod gcmp_tests {
    use super::*;

    #[test]
    fn gcmp_deterministic_and_pn_dependent() {
        let tk = [0x66u8; 16];
        let a2 = [0x02u8, 0, 0, 0, 0, 1];
        let a1 = [0x02u8, 0, 0, 0, 0, 2];
        let a3 = [0x02u8, 0, 0, 0, 0, 3];
        let pt = vec![0x41u8; 40];
        let e1 = gcmp_encrypt(&tk, 1, &a2, 0, &a1, &a3, 0, &pt);
        let e2 = gcmp_encrypt(&tk, 1, &a2, 0, &a1, &a3, 0, &pt);
        assert_eq!(e1, e2);
        let e3 = gcmp_encrypt(&tk, 2, &a2, 0, &a1, &a3, 0, &pt);
        assert_ne!(e1[8..], e3[8..]);
        // header: 8 bytes PN header, then ciphertext (stream), then 16-byte MIC
        assert_eq!(e1.len(), 8 + pt.len() + 16);
        assert_eq!(e1[2], 0x00); // ext IV byte 0
        assert_eq!(e1[3], 0x20); // ext IV byte with key id 0
    }

    #[test]
    fn gcmp_downlink_frame_shape() {
        let tk = [0x77u8; 16];
        let f = build_downlink_frame_gcmp(
            &tk, 1,
            &[0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            &[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            b"\x08\x00hello",
        );
        // 802.11 header 26 + GCMP hdr 8 + body 13 + MIC 16
        assert_eq!(f.len(), 26 + 8 + 13 + 16);
        assert_eq!(f[0], 0x88);
        assert_eq!(f[1], 0x42);
        assert_eq!(&f[4..10], &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9]);
    }
}


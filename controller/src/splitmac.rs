//! Split-MAC data plane: raw encrypted 802.11 frames between the AP's
//! `wifictl` netdev and the controller, with the controller owning CCMP/GCMP.
//!
//! Wire format on the GRE tunnel: an Ethernet frame with EtherType
//! `WIFICTL_ETH_P` whose payload is a complete 802.11 MPDU (header +
//! CCMP/GCMP header + ciphertext + MIC). The AP does no pairwise crypto.

use crate::ptk;
use crate::{StateKey, StateStore};

/// Locally-administered EtherType for raw 802.11 frames (must match the
/// AP mt76 `WIFICTL_ETH_P` and `ap/tunnel-setup.sh`).
pub const WIFICTL_ETH_P: u16 = 0x88B5;

pub fn mac_str(m: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut n = 0;
    for p in s.split(':') {
        if n >= 6 || p.len() != 2 {
            return None;
        }
        out[n] = u8::from_str_radix(p, 16).ok()?;
        n += 1;
    }
    (n == 6).then_some(out)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

#[derive(Clone, Debug)]
pub struct TkEntry {
    pub tk: [u8; 16],
    pub aa: [u8; 6],
    pub suite: String,
    pub tk_hex: String,
}

/// Look up the controller-derived TK for a client MAC.
pub fn lookup_tk(store: &StateStore, client: &str, at_ms: u64) -> Option<TkEntry> {
    let key = StateKey::UserField { client: client.to_string(), field: "tk".into() };
    let v = store.get(&key, at_ms)?;
    if !v.get("kck_verified").and_then(|x| x.as_bool()).unwrap_or(false) {
        return None;
    }
    let tk_hex = v.get("tk")?.as_str()?.to_string();
    let tk_bytes = hex_decode(&tk_hex)?;
    let tk: [u8; 16] = tk_bytes.try_into().ok()?;
    let aa = parse_mac(v.get("aa")?.as_str()?)?;
    let suite = v.get("suite").and_then(|x| x.as_str()).unwrap_or("ccmp").to_string();
    Some(TkEntry { tk, aa, suite, tk_hex })
}

/// Wrap a raw 802.11 frame in the split-MAC Ethernet frame. Destination is
/// broadcast so the AP bridge floods it to the wifictl netdev (and never
/// loops back to the GRE ingress port).
pub fn wrap_raw_80211(frame: &[u8], src: &[u8; 6]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + frame.len());
    out.extend_from_slice(&[0xff; 6]);
    out.extend_from_slice(src);
    out.extend_from_slice(&WIFICTL_ETH_P.to_be_bytes());
    out.extend_from_slice(frame);
    out
}

/// Strip the split-MAC Ethernet header; returns the raw 802.11 frame.
pub fn unwrap_raw_80211(eth: &[u8]) -> Option<&[u8]> {
    if eth.len() < 14 || u16::from_be_bytes([eth[12], eth[13]]) != WIFICTL_ETH_P {
        return None;
    }
    Some(&eth[14..])
}

fn is_qos(fc: u16) -> bool {
    (fc & 0x000c) == 0x0008 && (fc & 0x0080) != 0
}

/// Decrypt an uplink raw 802.11 frame into one or more Ethernet frames.
/// Returns (ethernet_frames, client_mac, tid, pn).
pub fn decrypt_uplink_frames(
    store: &StateStore,
    raw: &[u8],
    at_ms: u64,
) -> Result<(Vec<Vec<u8>>, [u8; 6], u8, u64), String> {
    if raw.len() < 24 {
        return Err("short 802.11 frame".into());
    }
    let fc = u16::from_le_bytes([raw[0], raw[1]]);
    if (fc & 0x000c) != 0x0008 {
        return Err("not a data frame".into());
    }
    if fc & 0x4000 == 0 {
        return Err("not protected".into());
    }
    let to_ds = fc & 0x0100 != 0;
    let from_ds = fc & 0x0200 != 0;
    if to_ds && from_ds {
        return Err("4-address not supported".into());
    }
    let qos = is_qos(fc);
    let hdr_len = 24 + if qos { 2 } else { 0 };
    if raw.len() < hdr_len {
        return Err("short header".into());
    }
    let a1 = &raw[4..10];
    let a2 = &raw[10..16];
    let a3 = &raw[16..22];
    // Uplink (To DS): A2 is the client/transmitter, A3 is the destination.
    // Downlink (From DS): A1 is the client/recipient, A3 is the source.
    let client: [u8; 6] = if to_ds {
        a2.try_into().unwrap()
    } else if from_ds {
        a1.try_into().unwrap()
    } else {
        return Err("not a DS frame".into());
    };
    let qos_ctl = if qos {
        u16::from_le_bytes([raw[24], raw[25]])
    } else {
        0
    };
    let tid = if qos { (qos_ctl & 0x0f) as u8 } else { 0 };

    let client_s = mac_str(&client);
    let entry = lookup_tk(store, &client_s, at_ms).ok_or("no TK for client")?;
    let (plaintext, pn) = match entry.suite.as_str() {
        "ccmp" => ptk::ccmp_decrypt_pn(&entry.tk, raw).map_err(|e| e.to_string())?,
        "gcmp" => return Err("gcmp decrypt not implemented".into()),
        other => return Err(format!("unsupported suite {other}")),
    };

    let mut frames = Vec::new();
    let amsdu = qos && (qos_ctl & 0x0080) != 0;
    if amsdu {
        let mut off = 0usize;
        while off + 14 <= plaintext.len() {
            let da = &plaintext[off..off + 6];
            let sa = &plaintext[off + 6..off + 12];
            let len = u16::from_be_bytes([plaintext[off + 12], plaintext[off + 13]]) as usize;
            if off + 14 + len > plaintext.len() {
                return Err("bad A-MSDU subframe".into());
            }
            let sub = &plaintext[off + 14..off + 14 + len];
            if sub.len() < 8 {
                return Err("short A-MSDU payload".into());
            }
            let mut eth = Vec::with_capacity(14 + sub.len() - 8);
            eth.extend_from_slice(da);
            eth.extend_from_slice(sa);
            eth.extend_from_slice(&sub[6..8]); // EtherType after LLC/SNAP
            eth.extend_from_slice(&sub[8..]);
            frames.push(eth);
            off += 14 + ((len + 3) & !3);
        }
    } else {
        if plaintext.len() < 8 {
            return Err("short LLC payload".into());
        }
        // LLC/SNAP: AA AA 03 00 00 00 <ethertype>
        if plaintext[0..3] != [0xAA, 0xAA, 0x03] {
            return Err("not LLC/SNAP".into());
        }
        let mut eth = Vec::with_capacity(14 + plaintext.len() - 8);
        if to_ds {
            eth.extend_from_slice(a3); // DA
            eth.extend_from_slice(a2); // SA = client
        } else {
            eth.extend_from_slice(a1); // DA = client
            eth.extend_from_slice(a3); // SA
        }
        eth.extend_from_slice(&plaintext[6..8]);
        eth.extend_from_slice(&plaintext[8..]);
        frames.push(eth);
    }
    Ok((frames, client, tid, pn))
}

/// Encrypt an Ethernet frame for downlink to a client. Returns the raw
/// 802.11 MPDU (the caller wraps it with `wrap_raw_80211`).
pub fn encrypt_downlink_frame(
    store: &StateStore,
    eth: &[u8],
    pn: u64,
    at_ms: u64,
) -> Result<Vec<u8>, String> {
    if eth.len() < 14 {
        return Err("short ethernet frame".into());
    }
    let dst: [u8; 6] = eth[0..6].try_into().unwrap();
    let src: [u8; 6] = eth[6..12].try_into().unwrap();
    let dst_s = mac_str(&dst);
    let entry = lookup_tk(store, &dst_s, at_ms).ok_or("no TK for client")?;
    let body = &eth[12..]; // ethertype + payload
    match entry.suite.as_str() {
        "ccmp" => Ok(ptk::build_downlink_frame(
            &entry.tk,
            pn,
            &entry.aa,
            &dst,
            &src,
            &dst,
            body,
        )),
        "gcmp" => Err("gcmp encrypt not implemented".into()),
        other => Err(format!("unsupported suite {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateStore;

    fn setup(tk: &[u8; 16], client: &str, aa: &str) -> StateStore {
        let store = StateStore::new("test");
        ptk::store_tk(&store, client, aa, "wifictl-lab-5g", true, tk, "ccmp");
        store
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let raw = vec![0x88, 0x42, 1, 2, 3];
        let src = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let w = wrap_raw_80211(&raw, &src);
        assert_eq!(unwrap_raw_80211(&w), Some(raw.as_slice()));
        let mut bad = w.clone();
        bad[12] = 0x08;
        assert!(unwrap_raw_80211(&bad).is_none());
    }

    #[test]
    fn decrypt_uplink_single_msdu() {
        let tk = [0x12u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let da = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let store = setup(&tk, &mac_str(&client), &mac_str(&bssid));
        let now = crate::now_ms();

        let ip_payload = b"\x08\x00hello-uplink";
        let mut body = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];
        body.extend_from_slice(ip_payload);
        let fc: u16 = 0x4188;
        let enc = ptk::ccmp_encrypt_fc(&tk, fc, 42, &client, 0, &bssid, &da, 0, &body);
        let mut raw = Vec::new();
        raw.extend_from_slice(&fc.to_le_bytes());
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&bssid); // A1
        raw.extend_from_slice(&client); // A2
        raw.extend_from_slice(&da); // A3
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&enc);

        let (frames, c, tid, pn) = decrypt_uplink_frames(&store, &raw, now).unwrap();
        assert_eq!(c, client);
        assert_eq!(tid, 0);
        assert_eq!(pn, 42);
        assert_eq!(frames.len(), 1);
        let eth = &frames[0];
        assert_eq!(&eth[0..6], &da);
        assert_eq!(&eth[6..12], &client);
        assert_eq!(&eth[12..14], &[0x08, 0x00]);
        assert_eq!(&eth[14..], b"hello-uplink");
    }

    #[test]
    fn encrypt_downlink_then_decrypt() {
        let tk = [0x34u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x12];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let store = setup(&tk, &mac_str(&client), &mac_str(&bssid));
        let now = crate::now_ms();

        let mut eth = Vec::new();
        eth.extend_from_slice(&client);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(b"hello-downlink");
        let raw = encrypt_downlink_frame(&store, &eth, 7, now).unwrap();
        assert_eq!(&raw[0..2], &0x4288u16.to_le_bytes());
        assert_eq!(&raw[4..10], &client);
        assert_eq!(&raw[10..16], &bssid);
        assert_eq!(&raw[16..22], &src);
        let pt = ptk::ccmp_decrypt(&tk, &raw).unwrap();
        assert_eq!(&pt[0..6], &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(&pt[6..8], &[0x08, 0x00]);
        assert_eq!(&pt[8..], b"hello-downlink");
    }
}

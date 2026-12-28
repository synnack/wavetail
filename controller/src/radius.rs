use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use serde_json::json;
use std::sync::Arc;
use crate::{now_ms, StateKey, StateStore};

type HmacMd5 = Hmac<Md5>;

pub const ACCESS_REQUEST: u8 = 1;
pub const ACCESS_ACCEPT: u8 = 2;
pub const ACCESS_REJECT: u8 = 3;
pub const ACCOUNTING_REQUEST: u8 = 4;
pub const ACCOUNTING_RESPONSE: u8 = 5;
pub const ACCESS_CHALLENGE: u8 = 11;
pub const DISCONNECT_REQUEST: u8 = 40;
pub const DISCONNECT_ACK: u8 = 41;
pub const DISCONNECT_NAK: u8 = 42;
pub const COA_REQUEST: u8 = 43;
pub const COA_ACK: u8 = 44;
pub const COA_NAK: u8 = 45;

pub const ATTR_USER_NAME: u8 = 1;
pub const ATTR_FILTER_ID: u8 = 11;
pub const ATTR_CALLED_STATION_ID: u8 = 30;
pub const ATTR_CALLING_STATION_ID: u8 = 31;
pub const ATTR_TUNNEL_TYPE: u8 = 64;
pub const ATTR_TUNNEL_MEDIUM_TYPE: u8 = 65;
pub const ATTR_TUNNEL_PRIVATE_GROUP_ID: u8 = 81;
pub const TUNNEL_TYPE_VLAN: u32 = 13;
pub const TUNNEL_MEDIUM_TYPE_IEEE_802: u32 = 6;
pub const ATTR_VENDOR_SPECIFIC: u8 = 26;
pub const ATTR_EAP_MESSAGE: u8 = 79;
pub const ATTR_MESSAGE_AUTHENTICATOR: u8 = 80;
pub const VENDOR_MICROSOFT: u32 = 311;
pub const MS_MPPE_SEND_KEY: u8 = 16;
pub const ATTR_ACCT_STATUS_TYPE: u8 = 40;
pub const ATTR_ACCT_SESSION_ID: u8 = 44;
pub const ATTR_FRAMED_IP_ADDRESS: u8 = 8;
pub const ATTR_ACCT_INPUT_OCTETS: u8 = 42;
pub const ATTR_ACCT_OUTPUT_OCTETS: u8 = 43;
pub const ATTR_NAS_IDENTIFIER: u8 = 60;
pub const ATTR_ACCT_DELAY_TIME: u8 = 104;
pub const ATTR_STATE: u8 = 24;
pub const ATTR_ACCT_SESSION_TIME: u8 = 46;
pub const ATTR_ACCT_TERMINATE_CAUSE: u8 = 49;
pub const MS_MPPE_RECV_KEY: u8 = 17;

#[derive(Clone, Debug)]
pub struct Attribute {
    pub typ: u8,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub code: u8,
    pub id: u8,
    pub authenticator: [u8; 16],
    pub attrs: Vec<Attribute>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl Packet {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 20 || data.len() > 4096 {
            return Err("bad radius packet length".into());
        }
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        if len < 20 || len != data.len() {
            return Err("radius length mismatch".into());
        }
        let mut authenticator = [0u8; 16];
        authenticator.copy_from_slice(&data[4..20]);
        let mut attrs = Vec::new();
        let mut pos = 20;
        while pos < len {
            if pos + 2 > len {
                return Err("truncated radius attribute".into());
            }
            let typ = data[pos];
            let alen = data[pos + 1] as usize;
            if alen < 2 || pos + alen > len {
                return Err("bad radius attribute length".into());
            }
            attrs.push(Attribute {
                typ,
                value: data[pos + 2..pos + alen].to_vec(),
            });
            pos += alen;
        }
        Ok(Self {
            code: data[0],
            id: data[1],
            authenticator,
            attrs,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.attrs.iter().map(|a| a.value.len() + 2).sum::<usize>());
        out.push(self.code);
        out.push(self.id);
        let len = 20 + self.attrs.iter().map(|a| a.value.len() + 2).sum::<usize>();
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&self.authenticator);
        for attr in &self.attrs {
            out.push(attr.typ);
            out.push((attr.value.len() + 2) as u8);
            out.extend_from_slice(&attr.value);
        }
        out
    }

    pub fn get(&self, typ: u8) -> Option<&[u8]> {
        self.attrs.iter().find(|a| a.typ == typ).map(|a| a.value.as_slice())
    }

    pub fn get_all(&self, typ: u8) -> Vec<&[u8]> {
        self.attrs
            .iter()
            .filter(|a| a.typ == typ)
            .map(|a| a.value.as_slice())
            .collect()
    }

    pub fn get_string(&self, typ: u8) -> Option<String> {
        self.get(typ)
            .map(|v| String::from_utf8_lossy(v).to_string())
    }

    /// Parse Filter-Id (RFC 2865 attr 11) as the client-role name. Multiple
    /// identical values are accepted; conflicting/empty/non-UTF8 values fail.
    pub fn filter_id(&self) -> Result<Option<String>, String> {
        let vals = self.get_all(ATTR_FILTER_ID);
        if vals.is_empty() {
            return Ok(None);
        }
        let mut out: Option<String> = None;
        for v in vals {
            let s = std::str::from_utf8(v).map_err(|_| "Filter-Id is not valid UTF-8".to_string())?;
            let s = s.trim();
            if s.is_empty() {
                return Err("empty Filter-Id".into());
            }
            if let Some(prev) = &out {
                if prev != s {
                    return Err("conflicting Filter-Id values".into());
                }
            } else {
                out = Some(s.to_string());
            }
        }
        Ok(out)
    }

    pub fn add(&mut self, typ: u8, value: Vec<u8>) {
        self.attrs.push(Attribute { typ, value });
    }

    pub fn remove(&mut self, typ: u8) {
        self.attrs.retain(|a| a.typ != typ);
    }

    pub fn has_eap_message(&self) -> bool {
        self.attrs.iter().any(|a| a.typ == ATTR_EAP_MESSAGE)
    }

    pub fn message_authenticator_attr(&self) -> Option<&Attribute> {
        self.attrs
            .iter()
            .find(|a| a.typ == ATTR_MESSAGE_AUTHENTICATOR && a.value.len() == 16)
    }

    /// Parse RFC 2868 tunnel attributes into the dynamic VLAN ID assigned by
    /// RADIUS, if any. Malformed, incomplete, conflicting, or tag-mismatched
    /// tunnel attributes fail closed with an error. No VLAN assignment yields
    /// `Ok(None)` (the caller falls back to the profile's static VLAN).
    pub fn tunnel_vlan(&self) -> Result<Option<u16>, String> {
        parse_tunnel_vlan(self)
    }
}

#[derive(Default)]
struct TunnelAttrs {
    typ: Option<u32>,
    medium: Option<u32>,
    group_id: Option<u16>,
}

fn parse_tunnel_type_value(v: &[u8]) -> Result<(u8, u32), String> {
    if v.len() != 4 || v[0] >= 32 {
        return Err("bad Tunnel-Type/Tunnel-Medium-Type attribute".into());
    }
    let tag = v[0];
    let val = ((v[1] as u32) << 16) | ((v[2] as u32) << 8) | v[3] as u32;
    Ok((tag, val))
}

fn parse_tunnel_group_id_value(v: &[u8]) -> Result<(u8, u16), String> {
    if v.is_empty() {
        return Err("empty Tunnel-Private-Group-ID".into());
    }
    let (tag, digits) = if v[0] < 32 {
        (v[0], &v[1..])
    } else {
        (0, v)
    };
    if digits.is_empty() || digits.len() > 4 || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err("invalid Tunnel-Private-Group-ID".into());
    }
    let mut id: u32 = 0;
    for b in digits {
        id = id * 10 + (b - b'0') as u32;
    }
    if id == 0 || id > 4094 {
        return Err(format!("VLAN id {id} out of range (1..4094)"));
    }
    Ok((tag, id as u16))
}

pub fn parse_tunnel_vlan(packet: &Packet) -> Result<Option<u16>, String> {
    let mut entries: std::collections::BTreeMap<u8, TunnelAttrs> = std::collections::BTreeMap::new();
    let mut saw_any = false;
    for attr in &packet.attrs {
        match attr.typ {
            ATTR_TUNNEL_TYPE => {
                saw_any = true;
                let (tag, typ) = parse_tunnel_type_value(&attr.value)?;
                let e = entries.entry(tag).or_default();
                if let Some(prev) = e.typ {
                    if prev != typ {
                        return Err("conflicting Tunnel-Type for tag".into());
                    }
                }
                e.typ = Some(typ);
            }
            ATTR_TUNNEL_MEDIUM_TYPE => {
                saw_any = true;
                let (tag, medium) = parse_tunnel_type_value(&attr.value)?;
                let e = entries.entry(tag).or_default();
                if let Some(prev) = e.medium {
                    if prev != medium {
                        return Err("conflicting Tunnel-Medium-Type for tag".into());
                    }
                }
                e.medium = Some(medium);
            }
            ATTR_TUNNEL_PRIVATE_GROUP_ID => {
                saw_any = true;
                let (tag, vid) = parse_tunnel_group_id_value(&attr.value)?;
                let e = entries.entry(tag).or_default();
                if let Some(prev) = e.group_id {
                    if prev != vid {
                        return Err("conflicting Tunnel-Private-Group-ID for tag".into());
                    }
                }
                e.group_id = Some(vid);
            }
            _ => {}
        }
    }
    if !saw_any {
        return Ok(None);
    }
    let mut assigned: Option<u16> = None;
    for (_tag, e) in entries {
        if e.group_id.is_none() && matches!(e.typ, Some(t) if t != TUNNEL_TYPE_VLAN) {
            // Complete non-VLAN tunnel attributes (e.g. GRE/PPTP) are not our concern.
            continue;
        }
        let touches_vlan = e.typ == Some(TUNNEL_TYPE_VLAN)
            || e.medium == Some(TUNNEL_MEDIUM_TYPE_IEEE_802)
            || e.group_id.is_some();
        if !touches_vlan {
            continue;
        }
        let Some(vid) = e.group_id else {
            return Err("incomplete VLAN tunnel attributes".into());
        };
        if e.typ != Some(TUNNEL_TYPE_VLAN) || e.medium != Some(TUNNEL_MEDIUM_TYPE_IEEE_802) {
            return Err("Tunnel-Private-Group-ID missing matching Tunnel-Type=VLAN/Tunnel-Medium-Type=IEEE-802".into());
        }
        if let Some(prev) = assigned {
            if prev != vid {
                return Err("conflicting dynamic VLAN assignments".into());
            }
        }
        assigned = Some(vid);
    }
    Ok(assigned)
}

pub fn remove_mppe_keys(packet: &mut Packet) {
    remove_ms_mppe_keys(packet);
}

pub fn verify_request_authenticator(packet: &Packet, secret: &[u8]) -> bool {
    // Only accounting/status requests use a computed Request Authenticator.
    let mut copy = packet.clone();
    copy.authenticator = [0u8; 16];
    let bytes = copy.encode();
    let mut h = Md5::new();
    h.update(&bytes);
    h.update(secret);
    let digest = h.finalize();
    constant_time_eq(&digest, &packet.authenticator)
}

pub fn sign_request_authenticator(packet: &mut Packet, secret: &[u8]) {
    let mut copy = packet.clone();
    copy.authenticator = [0u8; 16];
    let bytes = copy.encode();
    let mut h = Md5::new();
    h.update(&bytes);
    h.update(secret);
    let digest = h.finalize();
    packet.authenticator.copy_from_slice(&digest);
}

pub fn verify_response_authenticator(packet: &Packet, request_auth: &[u8; 16], secret: &[u8]) -> bool {
    let mut copy = packet.clone();
    copy.authenticator = *request_auth;
    // The response authenticator calculation uses the Request Authenticator in
    // the header and the response attributes (including Message-Authenticator).
    let bytes = copy.encode();
    let mut h = Md5::new();
    h.update(&bytes);
    h.update(secret);
    let digest = h.finalize();
    constant_time_eq(&digest, &packet.authenticator)
}

pub fn sign_response_authenticator(packet: &mut Packet, request_auth: &[u8; 16], secret: &[u8]) {
    let mut copy = packet.clone();
    copy.authenticator = *request_auth;
    let bytes = copy.encode();
    let mut h = Md5::new();
    h.update(&bytes);
    h.update(secret);
    let digest = h.finalize();
    packet.authenticator.copy_from_slice(&digest);
}

pub fn verify_message_authenticator(
    packet: &Packet,
    request_auth: Option<&[u8; 16]>,
    secret: &[u8],
) -> bool {
    let Some(attr) = packet.message_authenticator_attr() else {
        return false;
    };
    let expected = attr.value.clone();
    let mut copy = packet.clone();
    if let Some(auth) = request_auth {
        copy.authenticator = *auth;
    }
    for a in &mut copy.attrs {
        if a.typ == ATTR_MESSAGE_AUTHENTICATOR && a.value.len() == 16 {
            a.value.fill(0);
            break;
        }
    }
    let bytes = copy.encode();
    let mut mac = HmacMd5::new_from_slice(secret).expect("hmac key");
    mac.update(&bytes);
    let got = mac.finalize().into_bytes();
    constant_time_eq(&got, &expected)
}

pub fn set_message_authenticator(
    packet: &mut Packet,
    request_auth: Option<&[u8; 16]>,
    secret: &[u8],
) {
    let existing = packet
        .attrs
        .iter()
        .position(|a| a.typ == ATTR_MESSAGE_AUTHENTICATOR && a.value.len() == 16);
    if existing.is_none() {
        packet.add(ATTR_MESSAGE_AUTHENTICATOR, vec![0u8; 16]);
    }
    let mut copy = packet.clone();
    if let Some(auth) = request_auth {
        copy.authenticator = *auth;
    }
    for a in &mut copy.attrs {
        if a.typ == ATTR_MESSAGE_AUTHENTICATOR && a.value.len() == 16 {
            a.value.fill(0);
            break;
        }
    }
    let bytes = copy.encode();
    let mut mac = HmacMd5::new_from_slice(secret).expect("hmac key");
    mac.update(&bytes);
    let digest = mac.finalize().into_bytes();
    for a in &mut packet.attrs {
        if a.typ == ATTR_MESSAGE_AUTHENTICATOR && a.value.len() == 16 {
            a.value.copy_from_slice(&digest);
            break;
        }
    }
}

fn mppe_encrypt(secret: &[u8], request_auth: &[u8; 16], salt: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len());
    let mut prev: Vec<u8> = Vec::new();
    let mut block = 0usize;
    while block * 16 < plain.len() {
        let mut h = Md5::new();
        h.update(secret);
        if block == 0 {
            h.update(request_auth);
            h.update(salt);
        } else {
            h.update(&prev);
        }
        let b = h.finalize();
        let start = block * 16;
        let end = (start + 16).min(plain.len());
        let mut c_block = Vec::with_capacity(end - start);
        for i in start..end {
            c_block.push(plain[i] ^ b[i - start]);
        }
        out.extend_from_slice(&c_block);
        prev = c_block;
        block += 1;
    }
    out
}

fn mppe_decrypt(secret: &[u8], request_auth: &[u8; 16], salt: &[u8], cipher: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cipher.len());
    let mut prev: Vec<u8> = Vec::new();
    let mut block = 0usize;
    while block * 16 < cipher.len() {
        let mut h = Md5::new();
        h.update(secret);
        if block == 0 {
            h.update(request_auth);
            h.update(salt);
        } else {
            h.update(&prev);
        }
        let b = h.finalize();
        let start = block * 16;
        let end = (start + 16).min(cipher.len());
        let mut c_block = Vec::with_capacity(end - start);
        for i in start..end {
            out.push(cipher[i] ^ b[i - start]);
            c_block.push(cipher[i]);
        }
        prev = c_block;
        block += 1;
    }
    out
}


pub fn decrypt_user_password(
    encrypted: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if encrypted.is_empty() || encrypted.len() % 16 != 0 {
        return Err("bad user-password length".into());
    }
    let mut out = Vec::with_capacity(encrypted.len());
    let mut prev: Vec<u8> = Vec::new();
    for block in 0..encrypted.len() / 16 {
        let mut h = Md5::new();
        h.update(secret);
        if block == 0 {
            h.update(request_auth);
        } else {
            h.update(&prev);
        }
        let b = h.finalize();
        let start = block * 16;
        let c = &encrypted[start..start + 16];
        for i in 0..16 {
            out.push(c[i] ^ b[i]);
        }
        prev = c.to_vec();
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    Ok(out)
}

pub fn encrypt_user_password(
    plain: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Vec<u8> {
    let mut p = plain.to_vec();
    if p.is_empty() {
        p.push(0);
    }
    while p.len() % 16 != 0 {
        p.push(0);
    }
    let mut out = Vec::with_capacity(p.len());
    let mut prev: Vec<u8> = Vec::new();
    for block in 0..p.len() / 16 {
        let mut h = Md5::new();
        h.update(secret);
        if block == 0 {
            h.update(request_auth);
        } else {
            h.update(&prev);
        }
        let b = h.finalize();
        let start = block * 16;
        let mut c = Vec::with_capacity(16);
        for i in 0..16 {
            c.push(p[start + i] ^ b[i]);
        }
        out.extend_from_slice(&c);
        prev = c;
    }
    out
}

pub fn decrypt_mppe_key(
    attr_value: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if attr_value.len() < 2 + 16 {
        return Err("mppe key attribute too short".into());
    }
    let salt = &attr_value[..2];
    let ciphertext = &attr_value[2..];
    if ciphertext.len() % 16 != 0 {
        return Err("mppe ciphertext not block aligned".into());
    }
    let plain = mppe_decrypt(secret, request_auth, salt, ciphertext);
    let key_len = plain[0] as usize;
    if key_len == 0 || 1 + key_len > plain.len() {
        return Err("bad mppe key length".into());
    }
    Ok(plain[1..1 + key_len].to_vec())
}

pub fn encrypt_mppe_key(
    key: &[u8],
    salt: [u8; 2],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Vec<u8> {
    let mut plain = Vec::with_capacity(1 + key.len() + 15);
    plain.push(key.len() as u8);
    plain.extend_from_slice(key);
    while plain.len() % 16 != 0 {
        plain.push(0);
    }
    let cipher = mppe_encrypt(secret, request_auth, &salt, &plain);
    let mut out = Vec::with_capacity(2 + cipher.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&cipher);
    out
}

fn ms_subattrs(attr: &Attribute) -> Option<Vec<(u8, Vec<u8>)>> {
    if attr.typ != ATTR_VENDOR_SPECIFIC || attr.value.len() < 4 {
        return None;
    }
    let vendor = u32::from_be_bytes([attr.value[0], attr.value[1], attr.value[2], attr.value[3]]);
    if vendor != VENDOR_MICROSOFT {
        return None;
    }
    let mut subs = Vec::new();
    let mut pos = 4;
    while pos < attr.value.len() {
        if pos + 2 > attr.value.len() {
            return None;
        }
        let typ = attr.value[pos];
        let len = attr.value[pos + 1] as usize;
        if len < 2 || pos + len > attr.value.len() {
            return None;
        }
        subs.push((typ, attr.value[pos + 2..pos + len].to_vec()));
        pos += len;
    }
    Some(subs)
}

fn make_ms_vsa(typ: u8, value: &[u8]) -> Attribute {
    let mut v = Vec::with_capacity(6 + value.len());
    v.extend_from_slice(&VENDOR_MICROSOFT.to_be_bytes());
    v.push(typ);
    v.push((value.len() + 2) as u8);
    v.extend_from_slice(value);
    Attribute {
        typ: ATTR_VENDOR_SPECIFIC,
        value: v,
    }
}

fn remove_ms_mppe_keys(packet: &mut Packet) {
    let mut new_attrs = Vec::new();
    for attr in &packet.attrs {
        if let Some(subs) = ms_subattrs(attr) {
            let kept: Vec<(u8, Vec<u8>)> = subs
                .into_iter()
                .filter(|(t, _)| *t != MS_MPPE_SEND_KEY && *t != MS_MPPE_RECV_KEY)
                .collect();
            if kept.is_empty() {
                continue;
            }
            if kept.len() == 1 {
                new_attrs.push(make_ms_vsa(kept[0].0, &kept[0].1));
            } else {
                // Re-pack subattributes into VSAs, splitting if needed.
                let mut current: Vec<(u8, Vec<u8>)> = Vec::new();
                let mut current_len = 6usize;
                for (t, v) in kept {
                    let needed = 2 + v.len();
                    if current_len + needed > 255 && !current.is_empty() {
                        let mut val = Vec::new();
                        val.extend_from_slice(&VENDOR_MICROSOFT.to_be_bytes());
                        for (ct, cv) in current.drain(..) {
                            val.push(ct);
                            val.push((cv.len() + 2) as u8);
                            val.extend_from_slice(&cv);
                        }
                        new_attrs.push(Attribute { typ: ATTR_VENDOR_SPECIFIC, value: val });
                        current_len = 6;
                    }
                    current_len += needed;
                    current.push((t, v));
                }
                if !current.is_empty() {
                    let mut val = Vec::new();
                    val.extend_from_slice(&VENDOR_MICROSOFT.to_be_bytes());
                    for (ct, cv) in current {
                        val.push(ct);
                        val.push((cv.len() + 2) as u8);
                        val.extend_from_slice(&cv);
                    }
                    new_attrs.push(Attribute { typ: ATTR_VENDOR_SPECIFIC, value: val });
                }
            }
        } else {
            new_attrs.push(attr.clone());
        }
    }
    packet.attrs = new_attrs;
}

pub fn extract_msk(
    packet: &Packet,
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Result<Option<(Vec<u8>, Vec<u8>)>, String> {
    let mut recv = None;
    let mut send = None;
    for attr in &packet.attrs {
        if let Some(subs) = ms_subattrs(attr) {
            for (t, v) in subs {
                if t == MS_MPPE_RECV_KEY {
                    recv = Some(decrypt_mppe_key(&v, secret, request_auth)?);
                } else if t == MS_MPPE_SEND_KEY {
                    send = Some(decrypt_mppe_key(&v, secret, request_auth)?);
                }
            }
        }
    }
    match (recv, send) {
        (Some(r), Some(s)) => Ok(Some((r, s))),
        (None, None) => Ok(None),
        _ => Err("incomplete MS-MPPE key pair".into()),
    }
}

pub fn replace_mppe_keys(
    packet: &mut Packet,
    secret: &[u8],
    request_auth: &[u8; 16],
    recv: &[u8],
    send: &[u8],
) {
    remove_ms_mppe_keys(packet);
    let mut salt = [0u8; 2];
    let rng = ring::rand::SystemRandom::new();
    let _ = ring::rand::SecureRandom::fill(&rng, &mut salt);
    salt[0] |= 0x80;
    let recv_enc = encrypt_mppe_key(recv, salt, secret, request_auth);
    packet.attrs.push(make_ms_vsa(MS_MPPE_RECV_KEY, &recv_enc));
    let mut salt2 = [0u8; 2];
    let _ = ring::rand::SecureRandom::fill(&rng, &mut salt2);
    salt2[0] |= 0x80;
    if salt2 == salt {
        salt2[1] ^= 0x01;
    }
    let send_enc = encrypt_mppe_key(send, salt2, secret, request_auth);
    packet.attrs.push(make_ms_vsa(MS_MPPE_SEND_KEY, &send_enc));
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut count = 0;
    for part in s.trim().split(|c| c == ':' || c == '-') {
        if count >= 6 {
            return None;
        }
        out[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count == 6 { Some(out) } else { None }
}

/// Test hook: hex-encode bytes (for comparing captured PMKs).
pub fn test_hex(b: &[u8]) -> String {
    hex(b)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub(crate) fn bssid_from_called_station(s: &str) -> Option<[u8; 6]> {
    let head = s.split(':').take(6).collect::<Vec<_>>();
    if head.len() < 6 {
        return None;
    }
    let bssid = head.join(":");
    parse_mac(&bssid)
}

/// Extract SSID from Called-Station-Id (format: "AA-BB-CC-DD-EE-FF:SSID")
pub(crate) fn ssid_from_called_station(s: &str) -> Option<String> {
    // Called-Station-Id uses colons in the MAC but the SSID follows the last
    // MAC-colon. Format: "AA-BB-CC-DD-EE-FF:SSID" (or "AA:BB:CC:DD:EE:FF:SSID")
    // The MAC is exactly 6 fields; anything after is the SSID.
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 7 {
        return None;
    }
    // Rejoin everything after the 6th colon (MAC may use dashes or colons)
    let mac_parts = &parts[..6];
    let _ = mac_parts; // MAC is parts[0..6], SSID is parts[6..]
    Some(parts[6..].join(":"))
}

pub fn derive_pmkid(pmk: &[u8], aa: &[u8; 6], spa: &[u8; 6]) -> [u8; 16] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, pmk);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(b"PMK Name");
    ctx.update(aa);
    ctx.update(spa);
    let tag = ctx.sign();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    out
}

pub fn capture_pmk_from_accept(
    packet: &Packet,
    request: &Packet,
    secret: &[u8],
    request_auth: &[u8; 16],
    store: &StateStore,
) -> Result<Option<Vec<u8>>, String> {
    let Some((recv, send)) = extract_msk(packet, secret, request_auth)? else {
        return Ok(None);
    };
    let mut msk = Vec::with_capacity(recv.len() + send.len());
    msk.extend_from_slice(&recv);
    msk.extend_from_slice(&send);
    if msk.len() < 32 {
        return Err("MSK shorter than 32 bytes".into());
    }
    let pmk = msk[..32].to_vec();
    let Some(client_s) = request
        .get_string(ATTR_CALLING_STATION_ID)
        .or_else(|| packet.get_string(ATTR_CALLING_STATION_ID))
    else {
        return Ok(Some(pmk));
    };
    let Some(client_mac) = parse_mac(&client_s) else {
        return Ok(Some(pmk));
    };
    let called_station = request
        .get_string(ATTR_CALLED_STATION_ID)
        .or_else(|| packet.get_string(ATTR_CALLED_STATION_ID))
        .unwrap_or_default();
    let aa = bssid_from_called_station(&called_station)
        .unwrap_or([0u8; 6]);
    let ssid = ssid_from_called_station(&called_station).unwrap_or_default();
    let pmkid = derive_pmkid(&pmk, &aa, &client_mac);
    let client_key = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        client_mac[0], client_mac[1], client_mac[2], client_mac[3], client_mac[4], client_mac[5]
    );
    // Identities, in the two flavors that matter: the User-Name the RADIUS
    // server actually accepted, and the EAP outer identity from the original
    // Access-Request (often the anonymous identity, RFC 3748 §5.1).
    let radius_user = packet
        .get_string(ATTR_USER_NAME)
        .or_else(|| request.get_string(ATTR_USER_NAME))
        .unwrap_or_default();
    let outer_identity = request
        .get_string(ATTR_USER_NAME)
        .unwrap_or_else(|| packet.get_string(ATTR_USER_NAME).unwrap_or_default());
    if !radius_user.is_empty() || !outer_identity.is_empty() {
        store.set_local(
            StateKey::UserField {
                client: client_key.clone(),
                field: "identity".into(),
            },
            json!({
                "radius_user": if radius_user.is_empty() { serde_json::Value::Null } else { json!(radius_user) },
                "outer_identity": if outer_identity.is_empty() { serde_json::Value::Null } else { json!(outer_identity) },
                "at_ms": now_ms(),
            }),
            Some(now_ms() + 7 * 24 * 3600 * 1000),
        );
    }
    // Mark that a full RADIUS/EAP authentication just completed for this
    // client. The 4-way-handshake verifier compares this timestamp with the
    // current M1 to distinguish full EAP from cached-PMKSA OKC.
    let accept_now = now_ms();
    store.set_local(
        StateKey::UserField { client: client_key.clone(), field: "eap_auth_at".into() },
        json!(accept_now),
        Some(accept_now + 24 * 3600 * 1000),
    );
    // Key by (client, ssid): the PMK is scoped to the SSID it authenticated against.
    // Same SSID on different APs → same PMK, different PMKID (derived per-AP).
    store.set_local(
        StateKey::Pmk {
            client: client_key,
            pmkid: ssid,
        },
        json!({"pmk": hex(&pmk), "msk": hex(&msk), "pmkid": hex(&pmkid)}),
        Some(now_ms() + 24 * 3600 * 1000),
    );
    Ok(Some(pmk))
}


/// Best-effort presence record from RADIUS accounting: Start/Stop/Interim
/// for a client, stored in live state (synced to the peer controller) and
/// usable for session timelines. Returns the status type when a record was
/// written.
pub fn accounting_presence(
    packet: &Packet,
    store: &Arc<StateStore>,
) -> Result<Option<&'static str>, String> {
    let Some(user) = packet.get_string(ATTR_USER_NAME) else {
        return Ok(None);
    };
    let Some(client_s) = packet.get_string(ATTR_CALLING_STATION_ID) else {
        return Ok(None);
    };
    let Some(client_mac) = parse_mac(&client_s) else {
        return Ok(None);
    };
    let status_code = packet
        .get(40)
        .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
        .unwrap_or(0);
    let status = match status_code {
        1 => "Start",
        2 => "Stop",
        3 => "Interim-Update",
        _ => return Ok(None),
    };
    let client = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        client_mac[0], client_mac[1], client_mac[2], client_mac[3], client_mac[4], client_mac[5]
    );
    let mut fields = serde_json::Map::new();
    fields.insert("user".into(), serde_json::json!(user));
    fields.insert("status".into(), serde_json::json!(status));
    if let Some(session_id) = packet.get_string(ATTR_ACCT_SESSION_ID) {
        fields.insert("acct_session_id".into(), serde_json::json!(session_id));
    }
    if let Some(framed) = packet.get(ATTR_FRAMED_IP_ADDRESS) {
        if framed.len() == 4 {
            let ip = std::net::Ipv4Addr::new(framed[0], framed[1], framed[2], framed[3]);
            fields.insert("framed_ip".into(), serde_json::json!(ip.to_string()));
        }
    }
    let u32_be = |v: Option<&[u8]>| -> u64 {
        match v {
            Some(v) if v.len() == 4 => u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as u64,
            _ => 0,
        }
    };
    let input = u32_be(packet.get(ATTR_ACCT_INPUT_OCTETS));
    let output = u32_be(packet.get(ATTR_ACCT_OUTPUT_OCTETS));
    fields.insert("input_octets".into(), serde_json::json!(input));
    fields.insert("output_octets".into(), serde_json::json!(output));
    let session_time = u32_be(packet.get(ATTR_ACCT_SESSION_TIME));
    fields.insert("session_time_s".into(), serde_json::json!(session_time));
    let terminate = packet.get_string(49).unwrap_or_default();
    if !terminate.is_empty() {
        fields.insert("terminate_cause".into(), serde_json::json!(terminate));
    }
    store.set_local(
        StateKey::UserField { client: client.clone(), field: "radius_session".into() },
        serde_json::Value::Object(fields),
        Some(now_ms() + 24 * 3600 * 1000),
    );
    Ok(Some(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> Packet {
        let mut p = Packet {
            code: ACCESS_REQUEST,
            id: 7,
            authenticator: [0x11; 16],
            attrs: Vec::new(),
        };
        p.add(ATTR_USER_NAME, b"alice".to_vec());
        p.add(ATTR_CALLING_STATION_ID, b"aa:bb:cc:dd:ee:ff".to_vec());
        p.add(ATTR_CALLED_STATION_ID, b"00:11:22:33:44:55:test".to_vec());
        p
    }

    #[test]
    fn parse_rejects_malformed_packets() {
        assert!(Packet::parse(&[]).is_err());
        assert!(Packet::parse(&[1u8; 19]).is_err());
        let mut p = vec![1u8; 20];
        p[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert!(Packet::parse(&p).is_ok());
        let mut bad_len = p.clone();
        bad_len[2..4].copy_from_slice(&21u16.to_be_bytes());
        assert!(Packet::parse(&bad_len).is_err());
        let mut trunc_attr = p.clone();
        trunc_attr[2..4].copy_from_slice(&21u16.to_be_bytes());
        trunc_attr.push(1);
        assert!(Packet::parse(&trunc_attr).is_err());
        let mut short_attr = p.clone();
        short_attr[2..4].copy_from_slice(&22u16.to_be_bytes());
        short_attr.extend_from_slice(&[1, 1]);
        assert!(Packet::parse(&short_attr).is_err());
        let mut overlong = vec![0u8; 4097];
        overlong[2..4].copy_from_slice(&4097u16.to_be_bytes());
        assert!(Packet::parse(&overlong).is_err());
    }

    #[test]
    fn packet_roundtrip_and_message_authenticator() {
        let mut p = sample_request();
        p.add(ATTR_EAP_MESSAGE, vec![2, 1, 0, 5, 1]);
        let secret = b"shared-secret";
        set_message_authenticator(&mut p, None, secret);
        assert!(verify_message_authenticator(&p, None, secret));
        let bytes = p.encode();
        let parsed = Packet::parse(&bytes).unwrap();
        assert!(verify_message_authenticator(&parsed, None, secret));
        assert_eq!(parsed.get_string(ATTR_USER_NAME).unwrap(), "alice");
    }

    #[test]
    fn response_authenticator_roundtrip() {
        let req_auth = [0x22; 16];
        let mut resp = Packet {
            code: ACCESS_ACCEPT,
            id: 7,
            authenticator: [0; 16],
            attrs: vec![Attribute { typ: 18, value: b"hello".to_vec() }],
        };
        let secret = b"secret";
        set_message_authenticator(&mut resp, Some(&req_auth), secret);
        sign_response_authenticator(&mut resp, &req_auth, secret);
        assert!(verify_response_authenticator(&resp, &req_auth, secret));
        assert!(verify_message_authenticator(&resp, Some(&req_auth), secret));
    }

    #[test]
    fn mppe_key_encrypt_decrypt_and_reencrypt() {
        let req_auth = [0x33; 16];
        let upstream = b"upstream-secret";
        let ap = b"ap-secret";
        let recv = vec![0xaa; 32];
        let send = vec![0xbb; 32];
        let mut resp = Packet {
            code: ACCESS_ACCEPT,
            id: 9,
            authenticator: [0; 16],
            attrs: vec![],
        };
        replace_mppe_keys(&mut resp, upstream, &req_auth, &recv, &send);
        let (r, s) = extract_msk(&resp, upstream, &req_auth).unwrap().unwrap();
        assert_eq!(r, recv);
        assert_eq!(s, send);
        replace_mppe_keys(&mut resp, ap, &req_auth, &r, &s);
        let (r2, s2) = extract_msk(&resp, ap, &req_auth).unwrap().unwrap();
        assert_eq!(r2, recv);
        assert_eq!(s2, send);
        // Decrypting with the wrong secret must NOT return the original keys.
        // The key-length prefix is not an integrity check, so a wrong-secret
        // decrypt usually errors (garbage length byte) but can occasionally
        // "succeed" with a valid-looking length — the keys just won't match.
        if let Ok(Some((wrong_r, wrong_s))) = extract_msk(&resp, upstream, &req_auth) {
            assert_ne!(wrong_r, recv);
            assert_ne!(wrong_s, send);
        }
    }

    #[tokio::test]
    async fn accounting_presence_records_session() {
        use crate::StateStore;
        let store = std::sync::Arc::new(StateStore::new("test"));
        let mut req = Packet {
            code: ACCOUNTING_REQUEST,
            id: 3,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(ATTR_USER_NAME, b"alice".to_vec());
        req.add(ATTR_CALLING_STATION_ID, b"aa:bb:cc:dd:ee:ff".to_vec());
        req.add(ATTR_ACCT_STATUS_TYPE, [0, 0, 0, 1].to_vec());
        req.add(ATTR_ACCT_SESSION_ID, b"s-1".to_vec());
        req.add(ATTR_FRAMED_IP_ADDRESS, [10, 0, 0, 7].to_vec());
        req.add(ATTR_ACCT_INPUT_OCTETS, [0, 0, 1, 0].to_vec());
        req.add(ATTR_ACCT_OUTPUT_OCTETS, [0, 0, 2, 0].to_vec());
        req.add(ATTR_ACCT_SESSION_TIME, [0, 0, 0, 42].to_vec());
        let status = accounting_presence(&req, &store).unwrap().unwrap();
        assert_eq!(status, "Start");
        let key = StateKey::UserField {
            client: "aa:bb:cc:dd:ee:ff".into(),
            field: "radius_session".into(),
        };
        let stored = store.get(&key, crate::now_ms()).unwrap();
        assert_eq!(stored["status"], "Start");
        assert_eq!(stored["framed_ip"], "10.0.0.7");
        assert_eq!(stored["input_octets"], 256);
        assert_eq!(stored["session_time_s"], 42);
    }

    fn accept_with_tunnel(tag: Option<u8>, typ: Option<u32>, medium: Option<u32>, group: Option<&[u8]>) -> Packet {
        let mut p = Packet { code: ACCESS_ACCEPT, id: 1, authenticator: [0; 16], attrs: Vec::new() };
        let mut enc3 = |v: u32, t: u8| {
            let mut b = vec![t];
            b.push((v >> 16) as u8);
            b.push((v >> 8) as u8);
            b.push(v as u8);
            b
        };
        if let Some(t) = typ { p.add(ATTR_TUNNEL_TYPE, enc3(t, tag.unwrap_or(0))); }
        if let Some(m) = medium { p.add(ATTR_TUNNEL_MEDIUM_TYPE, enc3(m, tag.unwrap_or(0))); }
        if let Some(g) = group {
            let mut b = Vec::new();
            if let Some(t) = tag { b.push(t); }
            b.extend_from_slice(g);
            p.add(ATTR_TUNNEL_PRIVATE_GROUP_ID, b);
        }
        p
    }

    #[test]
    fn tunnel_vlan_parses_valid_untagged_and_tagged() {
        let p = accept_with_tunnel(None, Some(13), Some(6), Some(b"100"));
        assert_eq!(p.tunnel_vlan().unwrap(), Some(100));
        let p = accept_with_tunnel(Some(7), Some(13), Some(6), Some(b"4094"));
        assert_eq!(p.tunnel_vlan().unwrap(), Some(4094));
        let p = accept_with_tunnel(Some(0), Some(13), Some(6), Some(b"5"));
        assert_eq!(p.tunnel_vlan().unwrap(), Some(5));
        let mut none = Packet { code: ACCESS_ACCEPT, id: 1, authenticator: [0; 16], attrs: vec![] };
        none.add(ATTR_USER_NAME, b"alice".to_vec());
        assert_eq!(none.tunnel_vlan().unwrap(), None);
        // A non-VLAN tunnel type without a private group id is ignored.
        let other = accept_with_tunnel(None, Some(10), Some(6), None);
        assert_eq!(other.tunnel_vlan().unwrap(), None);
    }

    #[test]
    fn tunnel_vlan_fails_closed_on_malformed_or_mismatched() {
        for bad in [b"0".as_slice(), b"4095", b"abc", b"10a", b"", b"+10", b" 10", b"65535"] {
            let p = accept_with_tunnel(None, Some(13), Some(6), Some(bad));
            assert!(p.tunnel_vlan().is_err(), "group {:?} must fail", String::from_utf8_lossy(bad));
        }
        // Missing type/medium.
        assert!(accept_with_tunnel(None, None, Some(6), Some(b"10")).tunnel_vlan().is_err());
        assert!(accept_with_tunnel(None, Some(13), None, Some(b"10")).tunnel_vlan().is_err());
        // Wrong type/medium.
        assert!(accept_with_tunnel(None, Some(10), Some(6), Some(b"10")).tunnel_vlan().is_err());
        assert!(accept_with_tunnel(None, Some(13), Some(1), Some(b"10")).tunnel_vlan().is_err());
        // Tag mismatch: VLAN tuple tagged 7, group id tagged 8.
        let mut p = accept_with_tunnel(Some(7), Some(13), Some(6), None);
        p.add(ATTR_TUNNEL_PRIVATE_GROUP_ID, [8u8].into_iter().chain(*b"10").collect());
        assert!(p.tunnel_vlan().is_err());
        // Incomplete VLAN tuple (no group id).
        assert!(accept_with_tunnel(None, Some(13), Some(6), None).tunnel_vlan().is_err());
        // Bad Tunnel-Type attribute length/tag.
        let mut p = Packet { code: ACCESS_ACCEPT, id: 1, authenticator: [0; 16], attrs: vec![] };
        p.add(ATTR_TUNNEL_TYPE, vec![0, 0, 13]);
        assert!(p.tunnel_vlan().is_err());
        // Conflicting VLAN assignments on different tags.
        let mut p = accept_with_tunnel(Some(1), Some(13), Some(6), Some(b"10"));
        p.add(ATTR_TUNNEL_TYPE, vec![2, 0, 0, 13]);
        p.add(ATTR_TUNNEL_MEDIUM_TYPE, vec![2, 0, 0, 6]);
        p.add(ATTR_TUNNEL_PRIVATE_GROUP_ID, [2u8].into_iter().chain(*b"20").collect());
        assert!(p.tunnel_vlan().is_err());
    }

    #[test]
    fn pmkid_is_stable() {
        let pmk = [0x42; 32];
        let aa = [1, 2, 3, 4, 5, 6];
        let spa = [6, 5, 4, 3, 2, 1];
        assert_eq!(derive_pmkid(&pmk, &aa, &spa), derive_pmkid(&pmk, &aa, &spa));
    }
}

#[cfg(test)]
mod filter_id_tests {
    use super::*;

    #[test]
    fn filter_id_parses_and_rejects_conflicts() {
        let mut p = Packet { code: ACCESS_ACCEPT, id: 1, authenticator: [0; 16], attrs: Vec::new() };
        assert_eq!(p.filter_id().unwrap(), None);
        p.add(ATTR_FILTER_ID, b"managed-windows".to_vec());
        assert_eq!(p.filter_id().unwrap().as_deref(), Some("managed-windows"));
        p.add(ATTR_FILTER_ID, b"managed-windows".to_vec());
        assert_eq!(p.filter_id().unwrap().as_deref(), Some("managed-windows"));
        p.add(ATTR_FILTER_ID, b"other".to_vec());
        assert!(p.filter_id().is_err());
    }
}

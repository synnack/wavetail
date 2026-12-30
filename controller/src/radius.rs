use crate::fast_md5::Md5;
use std::sync::Arc;
use crate::{now_ms, StateKey, StateStore};

thread_local! {
    static HMAC_KEY_CACHE: std::cell::RefCell<Option<(Vec<u8>, Md5, Md5)>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) const RADIUS_FIXED_HEADER_LEN: usize = 4;
pub(crate) const RADIUS_HEADER_LEN: usize = 20;
pub(crate) const RADIUS_MAX_PACKET_LEN: usize = 4096;
pub(crate) const RADIUS_AUTHENTICATOR_LEN: usize = 16;
const RADIUS_ATTR_HEADER_LEN: usize = 2;
const RADIUS_ATTR_MAX_LEN: usize = 255;
const RADIUS_MSG_AUTH_LEN: usize = 16;
const MD5_BLOCK_LEN: usize = 64;
const MD5_DIGEST_LEN: usize = 16;
const HMAC_IPAD: u8 = 0x36;
const HMAC_OPAD: u8 = 0x5c;
pub(crate) const EAP_ATTR_MAX_LEN: usize = 253;
const MPPE_SALT_LEN: usize = 2;
const MPPE_SALT_FLAG: u8 = 0x80;

const ACCT_STATUS_START: u32 = 1;
const ACCT_STATUS_STOP: u32 = 2;
const ACCT_STATUS_INTERIM_UPDATE: u32 = 3;

fn hmac_md5_states(secret: &[u8]) -> (Md5, Md5) {
    HMAC_KEY_CACHE.with(|cell| {
        let mut guard = cell.borrow_mut();
        if let Some((cached_secret, ipad, opad)) = guard.as_ref() {
            if cached_secret.as_slice() == secret {
                return (*ipad, *opad);
            }
        }
        let mut key_block = [0u8; MD5_BLOCK_LEN];
        if secret.len() > MD5_BLOCK_LEN {
            let mut h = Md5::new();
            h.update(secret);
            let d = h.finalize();
            key_block[..MD5_DIGEST_LEN].copy_from_slice(&d);
        } else {
            key_block[..secret.len()].copy_from_slice(secret);
        }
        let mut ipad = [0u8; MD5_BLOCK_LEN];
        let mut opad = [0u8; MD5_BLOCK_LEN];
        for i in 0..MD5_BLOCK_LEN {
            ipad[i] = key_block[i] ^ HMAC_IPAD;
            opad[i] = key_block[i] ^ HMAC_OPAD;
        }
        let mut inner = Md5::new();
        inner.update(&ipad);
        let mut outer = Md5::new();
        outer.update(&opad);
        *guard = Some((secret.to_vec(), inner, outer));
        (inner, outer)
    })
}

fn hmac_md5_finish(inner: Md5, mut outer: Md5) -> [u8; MD5_DIGEST_LEN] {
    let digest = inner.finalize();
    outer.update(&digest);
    let out = outer.finalize();
    let mut tag = [0u8; MD5_DIGEST_LEN];
    tag.copy_from_slice(&out);
    tag
}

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
pub const ATTR_USER_PASSWORD: u8 = 2;
pub const ATTR_PROXY_STATE: u8 = 33;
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
/// RFC 2865 §5.3 Framed-MTU.
pub const ATTR_FRAMED_MTU: u8 = 12;
/// RFC 2865 §5.27 Session-Timeout (seconds).
pub const ATTR_SESSION_TIMEOUT: u8 = 27;
pub const ATTR_ACCT_INPUT_OCTETS: u8 = 42;
pub const ATTR_ACCT_OUTPUT_OCTETS: u8 = 43;
pub const ATTR_NAS_IDENTIFIER: u8 = 60;
pub const ATTR_ACCT_DELAY_TIME: u8 = 41;
/// RFC 5176 §3.5 Error-Cause attribute.
pub const ATTR_ERROR_CAUSE: u8 = 101;
pub const ATTR_STATE: u8 = 24;
pub const EAP_HEADER_LEN: usize = 4;
pub const EAP_FAILURE_CODE: u8 = 4;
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
    /// Parse a RADIUS packet (RFC 2865 §3): code, identifier, length
    /// (20..4096), authenticator, and type/length/value attributes.
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < RADIUS_HEADER_LEN || data.len() > RADIUS_MAX_PACKET_LEN {
            return Err("bad radius packet length".into());
        }
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        if len < RADIUS_HEADER_LEN || len != data.len() {
            return Err("radius length mismatch".into());
        }
        let mut authenticator = [0u8; RADIUS_AUTHENTICATOR_LEN];
        authenticator.copy_from_slice(&data[4..RADIUS_HEADER_LEN]);
        let mut attrs = Vec::new();
        let mut pos = RADIUS_HEADER_LEN;
        while pos < len {
            if pos + RADIUS_ATTR_HEADER_LEN > len {
                return Err("truncated radius attribute".into());
            }
            let typ = data[pos];
            let alen = data[pos + 1] as usize;
            if alen < RADIUS_ATTR_HEADER_LEN || pos + alen > len {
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

    /// Encode a RADIUS packet (RFC 2865 §3 / RFC 2866 §3 wire format).
    #[must_use] pub fn encode(&self) -> Vec<u8> {
        self.encode_with_authenticator(&self.authenticator, false)
    }

    /// Encode with an overridden header authenticator, optionally zeroing
    /// the Message-Authenticator attribute in place. Avoids cloning the
    /// whole packet and its attributes for every RADIUS signing/verify step.
    fn encode_with_authenticator(
        &self,
        authenticator: &[u8; 16],
        zero_message_authenticator: bool,
    ) -> Vec<u8> {
        let attrs_len: usize = self.attrs.iter().map(|a| a.value.len() + RADIUS_ATTR_HEADER_LEN).sum();
        let len = RADIUS_HEADER_LEN + attrs_len;
        let mut out = Vec::with_capacity(len);
        out.push(self.code);
        out.push(self.id);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(authenticator);
        for attr in &self.attrs {
            out.push(attr.typ);
            out.push((attr.value.len() + RADIUS_ATTR_HEADER_LEN) as u8);
            if zero_message_authenticator
                && attr.typ == ATTR_MESSAGE_AUTHENTICATOR
                && attr.value.len() == RADIUS_MSG_AUTH_LEN
            {
                out.extend_from_slice(&[0u8; RADIUS_MSG_AUTH_LEN]);
            } else {
                out.extend_from_slice(&attr.value);
            }
        }
        out
    }

    #[must_use] pub fn get(&self, typ: u8) -> Option<&[u8]> {
        self.attrs.iter().find(|a| a.typ == typ).map(|a| a.value.as_slice())
    }

    #[must_use] pub fn get_all(&self, typ: u8) -> Vec<&[u8]> {
        self.attrs
            .iter()
            .filter(|a| a.typ == typ)
            .map(|a| a.value.as_slice())
            .collect()
    }

    #[must_use] pub fn get_string(&self, typ: u8) -> Option<String> {
        self.get(typ)
            .map(|v| String::from_utf8_lossy(v).to_string())
    }

    /// Borrow a UTF-8 attribute value without allocating (hot accept path).
    #[must_use] pub fn get_str(&self, typ: u8) -> Option<&str> {
        std::str::from_utf8(self.get(typ)?).ok()
    }

    /// Parse Filter-Id (RFC 2865 attr 11) as the client-role name. Multiple
    /// identical values are accepted; conflicting/empty/non-UTF8 values fail.
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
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

    #[must_use] pub fn has_eap_message(&self) -> bool {
        self.attrs.iter().any(|a| a.typ == ATTR_EAP_MESSAGE)
    }

    #[must_use] pub fn message_authenticator_attr(&self) -> Option<&Attribute> {
        self.attrs
            .iter()
            .find(|a| a.typ == ATTR_MESSAGE_AUTHENTICATOR && a.value.len() == RADIUS_MSG_AUTH_LEN)
    }

    /// Parse RFC 2868 tunnel attributes into the dynamic VLAN ID assigned by
    /// RADIUS, if any. Malformed, incomplete, conflicting, or tag-mismatched
    /// tunnel attributes fail closed with an error. No VLAN assignment yields
    /// `Ok(None)` (the caller falls back to the profile's static VLAN).
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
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
    let val = (u32::from(v[1]) << 16) | (u32::from(v[2]) << 8) | u32::from(v[3]);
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
    if digits.is_empty() || digits.len() > 4 || !digits.iter().all(u8::is_ascii_digit) {
        return Err("invalid Tunnel-Private-Group-ID".into());
    }
    let mut id: u32 = 0;
    for b in digits {
        id = id * 10 + u32::from(b - b'0');
    }
    if id == 0 || id > 4094 {
        return Err(format!("VLAN id {id} out of range (1..4094)"));
    }
    Ok((tag, id as u16))
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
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

/// Verify a RADIUS Request Authenticator (RFC 2865 §3; accounting
/// Request Authenticator per RFC 2866 §3/§4.1): MD5 of the packet with a
/// zero authenticator field plus the shared secret.
#[must_use] pub fn verify_request_authenticator(packet: &Packet, secret: &[u8]) -> bool {
    // Only accounting/status requests use a computed Request Authenticator.
    let bytes = packet.encode_with_authenticator(&[0u8; RADIUS_AUTHENTICATOR_LEN], false);
    let mut h = Md5::new();
    h.update(&bytes);
    h.update(secret);
    let digest = h.finalize();
    constant_time_eq(&digest, &packet.authenticator)
}

/// Sign a RADIUS Request Authenticator (RFC 2865 §3, RFC 2866 §3/§4.1).
pub fn sign_request_authenticator(packet: &mut Packet, secret: &[u8]) {
    let bytes = packet.encode_with_authenticator(&[0u8; RADIUS_AUTHENTICATOR_LEN], false);
    let mut h = Md5::new();
    h.update(&bytes);
    h.update(secret);
    let digest = h.finalize();
    packet.authenticator.copy_from_slice(&digest);
}

/// Verify a RADIUS Response Authenticator (RFC 2865 §3): MD5 of the response
/// with the Request Authenticator in the header plus the shared secret.
#[must_use] pub fn verify_response_authenticator(packet: &Packet, request_auth: &[u8; 16], secret: &[u8]) -> bool {
    // The response authenticator calculation uses the Request Authenticator in
    // the header and the response attributes (including Message-Authenticator).
    let bytes = packet.encode_with_authenticator(request_auth, false);
    let mut h = Md5::new();
    h.update(&bytes);
    h.update(secret);
    let digest = h.finalize();
    constant_time_eq(&digest, &packet.authenticator)
}

/// Sign a RADIUS Response Authenticator (RFC 2865 §3).
pub fn sign_response_authenticator(packet: &mut Packet, request_auth: &[u8; 16], secret: &[u8]) {
    let bytes = packet.encode_with_authenticator(request_auth, false);
    let mut h = Md5::new();
    h.update(&bytes);
    h.update(secret);
    let digest = h.finalize();
    packet.authenticator.copy_from_slice(&digest);
}

/// Verify a response authenticator directly on raw wire bytes, avoiding a
/// full Packet parse on the EAP hot path (RFC 2865 §3).
#[must_use] pub fn verify_response_authenticator_raw(
    raw: &[u8],
    request_auth: &[u8; 16],
    secret: &[u8],
) -> bool {
    if raw.len() < 20 {
        return false;
    }
    let mut h = Md5::new();
    h.update(&raw[..4]);
    h.update(request_auth);
    h.update(&raw[20..]);
    h.update(secret);
    let digest = h.finalize();
    constant_time_eq(&digest, &raw[4..20])
}

/// Verify the Message-Authenticator attribute directly on raw wire bytes.
/// Uses a thread-local scratch copy so the hot path does not allocate a
/// Packet or its attribute vectors. RFC 3579 §3.2: HMAC-MD5 over the packet
/// with the Message-Authenticator value zeroed and the Request Authenticator
/// substituted in the header.
#[must_use] pub fn verify_message_authenticator_raw(
    raw: &[u8],
    request_auth: Option<&[u8; 16]>,
    secret: &[u8],
) -> bool {
    if raw.len() < 20 {
        return false;
    }
    let mut ma_off: Option<usize> = None;
    let mut pos = 20usize;
    while pos + 2 <= raw.len() {
        let typ = raw[pos];
        let alen = raw[pos + 1] as usize;
        if alen < 2 || pos + alen > raw.len() {
            return false;
        }
        if typ == ATTR_MESSAGE_AUTHENTICATOR && alen == 18 {
            ma_off = Some(pos + 2);
            break;
        }
        pos += alen;
    }
    let Some(ma_off) = ma_off else { return false; };
    verify_message_authenticator_raw_at(raw, ma_off, request_auth, secret)
}

/// Verify Message-Authenticator when the caller already located its value
/// offset during its own attribute scan (saves a second scan per reply).
#[must_use] pub fn verify_message_authenticator_raw_at(
    raw: &[u8],
    ma_off: usize,
    request_auth: Option<&[u8; 16]>,
    secret: &[u8],
) -> bool {
    if raw.len() < 20 || ma_off < 22 || ma_off + 16 > raw.len() {
        return false;
    }
    let mut expected = [0u8; 16];
    expected.copy_from_slice(&raw[ma_off..ma_off + 16]);
    let (mut inner, opad) = hmac_md5_states(secret);
    inner.update(&raw[..4]);
    if let Some(auth) = request_auth {
        inner.update(auth);
    } else {
        inner.update(&raw[4..20]);
    }
    inner.update(&raw[20..ma_off]);
    inner.update(&[0u8; 16]);
    inner.update(&raw[ma_off + 16..]);
    let got = hmac_md5_finish(inner, opad);
    constant_time_eq(&got, &expected)
}

fn push_wire_attr(out: &mut Vec<u8>, typ: u8, value: &[u8]) {
    out.push(typ);
    out.push((value.len() + 2) as u8);
    out.extend_from_slice(value);
}

/// EAP MTU advertised in Framed-MTU (RFC 3579 §2.4). 1400 keeps the EAP
/// packet (Framed-MTU minus the 4-octet `EAPoL` header) within the common
/// 802.11/EAP transport budget without relying on method fragmentation.
pub const EAP_FRAMED_MTU: u32 = 1400;

/// Build an Access-Request wire packet with its Message-Authenticator set,
/// without allocating a Packet or attribute vectors. RFC 2865 §4.1/§5.1/
/// §5.30/§5.31/§5.32/§5.24, RFC 3579 §3.1/§3.2 (EAP-Message fragmentation
/// and Message-Authenticator).
#[must_use] pub fn encode_access_request(
    id: u8,
    authenticator: [u8; 16],
    client_s: &str,
    bssid: &[u8; 6],
    ssid: &str,
    user_name: &str,
    eap: &[u8],
    state: Option<&[u8]>,
    nas_identifier: &str,
    secret: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + eap.len() + state.map_or(0, <[u8]>::len) + ssid.len());
    out.extend_from_slice(&[ACCESS_REQUEST, id, 0, 0]);
    out.extend_from_slice(&authenticator);
    if !user_name.is_empty() {
        push_wire_attr(&mut out, ATTR_USER_NAME, user_name.as_bytes());
    }
    push_wire_attr(&mut out, ATTR_NAS_IDENTIFIER, nas_identifier.as_bytes());
    // RFC 3579 §2.4: advertise the 802.11 EAP MTU so the server bounds
    // EAP-Message size; subtract 4 for the EAPoL header on the link.
    push_wire_attr(&mut out, ATTR_FRAMED_MTU, &EAP_FRAMED_MTU.to_be_bytes());
    push_wire_attr(&mut out, ATTR_CALLING_STATION_ID, client_s.as_bytes());
    out.push(ATTR_CALLED_STATION_ID);
    out.push((20 + ssid.len()) as u8);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bssid.iter().enumerate() {
        if i > 0 {
            out.push(b':');
        }
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
    out.push(b':');
    out.extend_from_slice(ssid.as_bytes());
    for chunk in eap.chunks(EAP_ATTR_MAX_LEN) {
        push_wire_attr(&mut out, ATTR_EAP_MESSAGE, chunk);
    }
    if let Some(st) = state {
        push_wire_attr(&mut out, ATTR_STATE, st);
    }
    // Message-Authenticator placeholder (type 80, len 18, 16 zero bytes).
    let ma_off = out.len() + 2;
    out.extend_from_slice(&[ATTR_MESSAGE_AUTHENTICATOR, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let len = out.len() as u16;
    out[2..4].copy_from_slice(&len.to_be_bytes());
    let (mut inner, opad) = hmac_md5_states(secret);
    inner.update(&out);
    let digest = hmac_md5_finish(inner, opad);
    out[ma_off..ma_off + 16].copy_from_slice(&digest);
    out
}

/// Build an Accounting-Request wire packet (RFC 2866): header authenticator
/// is MD5(code+id+len+16 zeros+attrs+secret), avoiding Packet/attribute Vecs
/// on the EAP accept accounting path.
#[must_use] pub fn encode_accounting_request(
    id: u8,
    status_type: u32,
    session_id: &str,
    user_name: &str,
    calling: &str,
    called: &str,
    nas_identifier: &str,
    session_time_s: u32,
    in_octets: u32,
    out_octets: u32,
    terminate: Option<u32>,
    delay_s: u32,
    secret: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&[ACCOUNTING_REQUEST, id, 0, 0]);
    out.extend_from_slice(&[0u8; 16]);
    let be32 = |v: u32| v.to_be_bytes();
    push_wire_attr(&mut out, ATTR_ACCT_STATUS_TYPE, &be32(status_type));
    push_wire_attr(&mut out, ATTR_ACCT_SESSION_ID, session_id.as_bytes());
    push_wire_attr(&mut out, ATTR_USER_NAME, user_name.as_bytes());
    push_wire_attr(&mut out, ATTR_CALLING_STATION_ID, calling.as_bytes());
    push_wire_attr(&mut out, ATTR_CALLED_STATION_ID, called.as_bytes());
    push_wire_attr(&mut out, ATTR_NAS_IDENTIFIER, nas_identifier.as_bytes());
    push_wire_attr(&mut out, ATTR_ACCT_SESSION_TIME, &be32(session_time_s));
    push_wire_attr(&mut out, ATTR_ACCT_INPUT_OCTETS, &be32(in_octets));
    push_wire_attr(&mut out, ATTR_ACCT_OUTPUT_OCTETS, &be32(out_octets));
    if let Some(t) = terminate {
        push_wire_attr(&mut out, ATTR_ACCT_TERMINATE_CAUSE, &be32(t));
    }
    push_wire_attr(&mut out, ATTR_ACCT_DELAY_TIME, &be32(delay_s));
    let len = out.len() as u16;
    out[2..4].copy_from_slice(&len.to_be_bytes());
    let mut h = Md5::new();
    h.update(&out);
    h.update(secret);
    let digest = h.finalize();
    out[4..20].copy_from_slice(&digest);
    out
}

/// Validate an EAP packet carried in one or more EAP-Message attributes
/// (RFC 3748 §4, RFC 3579 §2.2/§3.1) without allocating a concatenated copy:
/// Code/Length fields, exact total length, and optional expected Code.
#[must_use]
pub(crate) fn eap_attrs_valid(packet: &Packet, expected_code: Option<u8>) -> bool {
    let mut first = [0u8; 4];
    let mut have = 0usize;
    let mut total = 0usize;
    for a in &packet.attrs {
        if a.typ != ATTR_EAP_MESSAGE {
            continue;
        }
        if have < first.len() {
            let take = (first.len() - have).min(a.value.len());
            first[have..have + take].copy_from_slice(&a.value[..take]);
            have += take;
        }
        total += a.value.len();
    }
    if total < EAP_HEADER_LEN || have < EAP_HEADER_LEN {
        return false;
    }
    let len = u16::from_be_bytes([first[2], first[3]]) as usize;
    if len != total {
        return false;
    }
    if expected_code.is_some_and(|c| first[0] != c) {
        return false;
    }
    match first[0] {
        1 | 2 => len >= 5,
        3 | 4 => len == EAP_HEADER_LEN,
        _ => false,
    }
}

/// Validate a standalone EAP packet (RFC 3748 §4): Code/Length and exact size.
#[must_use]
pub(crate) fn eap_packet_valid(eap: &[u8], expected_code: Option<u8>) -> bool {
    if eap.len() < EAP_HEADER_LEN {
        return false;
    }
    let len = u16::from_be_bytes([eap[2], eap[3]]) as usize;
    if len != eap.len() {
        return false;
    }
    if expected_code.is_some_and(|c| eap[0] != c) {
        return false;
    }
    match eap[0] {
        1 | 2 => len >= 5,
        3 | 4 => len == EAP_HEADER_LEN,
        _ => false,
    }
}

/// Verify Message-Authenticator (RFC 3579 §3.2): HMAC-MD5 over the packet
/// with the attribute zeroed and the request/response authenticator in place.
#[must_use] pub fn verify_message_authenticator(
    packet: &Packet,
    request_auth: Option<&[u8; 16]>,
    secret: &[u8],
) -> bool {
    let Some(attr) = packet.message_authenticator_attr() else {
        return false;
    };
    if attr.value.len() != 16 {
        return false;
    }
    let mut expected = [0u8; 16];
    expected.copy_from_slice(&attr.value);
    let auth = request_auth.unwrap_or(&packet.authenticator);
    let bytes = packet.encode_with_authenticator(auth, true);
    let (mut inner, opad) = hmac_md5_states(secret);
    inner.update(&bytes);
    let got = hmac_md5_finish(inner, opad);
    constant_time_eq(&got, &expected)
}

/// Add/update Message-Authenticator (RFC 3579 §3.2).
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
    let auth = request_auth.unwrap_or(&packet.authenticator);
    let bytes = packet.encode_with_authenticator(auth, true);
    let (mut inner, opad) = hmac_md5_states(secret);
    inner.update(&bytes);
    let digest = hmac_md5_finish(inner, opad);
    for a in &mut packet.attrs {
        if a.typ == ATTR_MESSAGE_AUTHENTICATOR && a.value.len() == 16 {
            a.value.copy_from_slice(&digest);
            break;
        }
    }
}

/// MS-MPPE key hiding (RFC 2548 §2.4.2/§2.4.3, using the RFC 2865 §5.2
/// MD5 chaining with a 2-byte salt).
fn mppe_encrypt(secret: &[u8], request_auth: &[u8; 16], salt: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len());
    let mut prev = [0u8; MD5_DIGEST_LEN];
    for (block, chunk) in plain.chunks(MD5_DIGEST_LEN).enumerate() {
        let mut h = Md5::new();
        h.update(secret);
        if block == 0 {
            h.update(request_auth);
            h.update(salt);
        } else {
            h.update(&prev);
        }
        let b = h.finalize();
        let mut c_block = [0u8; MD5_DIGEST_LEN];
        for i in 0..chunk.len() {
            let c = chunk[i] ^ b[i];
            out.push(c);
            c_block[i] = c;
        }
        prev = c_block;
    }
    out
}

/// Inverse of the MS-MPPE key hiding algorithm (RFC 2548 §2.4.2/§2.4.3).
fn mppe_decrypt(secret: &[u8], request_auth: &[u8; 16], salt: &[u8], cipher: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cipher.len());
    let mut prev = [0u8; MD5_DIGEST_LEN];
    for (block, chunk) in cipher.chunks_exact(MD5_DIGEST_LEN).enumerate() {
        let mut h = Md5::new();
        h.update(secret);
        if block == 0 {
            h.update(request_auth);
            h.update(salt);
        } else {
            h.update(&prev);
        }
        let b = h.finalize();
        for i in 0..MD5_DIGEST_LEN {
            out.push(chunk[i] ^ b[i]);
        }
        prev.copy_from_slice(chunk);
    }
    out
}


/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// Decrypt User-Password (RFC 2865 §5.2): 16-octet blocks `XORed` with
/// MD5(secret || Request Authenticator) / MD5(secret || previous ciphertext),
/// then strip trailing NUL padding.
pub fn decrypt_user_password(
    encrypted: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if encrypted.is_empty() || encrypted.len() % MD5_DIGEST_LEN != 0 {
        return Err("bad user-password length".into());
    }
    let mut out = Vec::with_capacity(encrypted.len());
    let mut prev = [0u8; MD5_DIGEST_LEN];
    for block in 0..encrypted.len() / MD5_DIGEST_LEN {
        let mut h = Md5::new();
        h.update(secret);
        if block == 0 {
            h.update(request_auth);
        } else {
            h.update(&prev);
        }
        let b = h.finalize();
        let start = block * MD5_DIGEST_LEN;
        let c = &encrypted[start..start + MD5_DIGEST_LEN];
        for i in 0..MD5_DIGEST_LEN {
            out.push(c[i] ^ b[i]);
        }
        prev.copy_from_slice(c);
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    Ok(out)
}

/// Hide User-Password (RFC 2865 §5.2): NUL-pad to a 16-octet boundary and
/// XOR each block with MD5(secret || Request Authenticator / previous block).
#[must_use] pub fn encrypt_user_password(
    plain: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Vec<u8> {
    let mut p = plain.to_vec();
    if p.is_empty() {
        p.push(0);
    }
    while p.len() % MD5_DIGEST_LEN != 0 {
        p.push(0);
    }
    let mut out = Vec::with_capacity(p.len());
    let mut prev = [0u8; MD5_DIGEST_LEN];
    for block in 0..p.len() / MD5_DIGEST_LEN {
        let mut h = Md5::new();
        h.update(secret);
        if block == 0 {
            h.update(request_auth);
        } else {
            h.update(&prev);
        }
        let b = h.finalize();
        let start = block * MD5_DIGEST_LEN;
        let mut c = [0u8; MD5_DIGEST_LEN];
        for i in 0..MD5_DIGEST_LEN {
            c[i] = p[start + i] ^ b[i];
        }
        out.extend_from_slice(&c);
        prev = c;
    }
    out
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// Decrypt an MS-MPPE-Send-Key/Recv-Key value (RFC 2548 §2.4.2/§2.4.3):
/// salt + hidden key string, first plaintext byte is key length.
pub fn decrypt_mppe_key(
    attr_value: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if attr_value.len() < MPPE_SALT_LEN + MD5_DIGEST_LEN {
        return Err("mppe key attribute too short".into());
    }
    let salt = &attr_value[..MPPE_SALT_LEN];
    let ciphertext = &attr_value[MPPE_SALT_LEN..];
    if ciphertext.len() % MD5_DIGEST_LEN != 0 {
        return Err("mppe ciphertext not block aligned".into());
    }
    let mut plain = mppe_decrypt(secret, request_auth, salt, ciphertext);
    let key_len = plain[0] as usize;
    if key_len == 0 || 1 + key_len > plain.len() {
        return Err("bad mppe key length".into());
    }
    plain.copy_within(1..=key_len, 0);
    plain.truncate(key_len);
    Ok(plain)
}

/// Encrypt an MS-MPPE-Send-Key/Recv-Key value (RFC 2548 §2.4.2/§2.4.3):
/// prepend key length, pad to 16 octets, prepend salt.
/// # Errors
///
/// Returns an error when the key length does not fit the 1-octet length field.
pub fn encrypt_mppe_key(
    key: &[u8],
    salt: [u8; 2],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if key.is_empty() || key.len() > 255 {
        return Err(format!("MS-MPPE key length {} out of range 1..=255", key.len()));
    }
    let mut plain = Vec::with_capacity(1 + key.len() + MD5_DIGEST_LEN - 1);
    plain.push(key.len() as u8);
    plain.extend_from_slice(key);
    while plain.len() % MD5_DIGEST_LEN != 0 {
        plain.push(0);
    }
    let cipher = mppe_encrypt(secret, request_auth, &salt, &plain);
    let mut out = Vec::with_capacity(MPPE_SALT_LEN + cipher.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&cipher);
    Ok(out)
}

/// Decode Microsoft Vendor-Specific subattributes (RFC 2865 §5.26 vendor id
/// 311, RFC 2548 §2 subattribute format).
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

/// Build a Microsoft VSA (RFC 2865 §5.26, RFC 2548 §2).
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

/// Pack Microsoft vendor subattributes into one or more 255-byte VSAs
/// (RFC 2865 §5.26, RFC 2548 §2).
fn pack_ms_subattrs(subs: Vec<(u8, Vec<u8>)>) -> Vec<Attribute> {
    let mut out = Vec::new();
    let mut current: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut current_len = 6usize;
    for (t, v) in subs {
        let needed = 2 + v.len();
        if current_len + needed > RADIUS_ATTR_MAX_LEN && !current.is_empty() {
            let mut val = Vec::new();
            val.extend_from_slice(&VENDOR_MICROSOFT.to_be_bytes());
            for (ct, cv) in current.drain(..) {
                val.push(ct);
                val.push((cv.len() + 2) as u8);
                val.extend_from_slice(&cv);
            }
            out.push(Attribute { typ: ATTR_VENDOR_SPECIFIC, value: val });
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
        out.push(Attribute { typ: ATTR_VENDOR_SPECIFIC, value: val });
    }
    out
}

/// Remove MS-MPPE-Send-Key/Recv-Key subattributes from Microsoft VSAs
/// (RFC 2548 §2.4.2/§2.4.3) while preserving other subattributes.
fn remove_ms_mppe_keys(packet: &mut Packet) {
    let attrs = std::mem::take(&mut packet.attrs);
    let mut new_attrs = Vec::with_capacity(attrs.len());
    for attr in attrs {
        let Some(subs) = ms_subattrs(&attr) else {
            new_attrs.push(attr);
            continue;
        };
        if !subs.iter().any(|(t, _)| *t == MS_MPPE_SEND_KEY || *t == MS_MPPE_RECV_KEY) {
            new_attrs.push(attr);
            continue;
        }
        let kept: Vec<(u8, Vec<u8>)> = subs
            .into_iter()
            .filter(|(t, _)| *t != MS_MPPE_SEND_KEY && *t != MS_MPPE_RECV_KEY)
            .collect();
        new_attrs.extend(pack_ms_subattrs(kept));
    }
    packet.attrs = new_attrs;
}

type MskPair = (Vec<u8>, Vec<u8>);

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// Extract the 32-byte send/recv MS-MPPE keys (the RADIUS MSK halves) from
/// MS-MPPE vendor attributes (RFC 2548 §2.4.2/§2.4.3, RFC 2865 §5.26).
pub fn extract_msk(
    packet: &Packet,
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Result<Option<MskPair>, String> {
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

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// Replace MS-MPPE-Send-Key/Recv-Key with fresh salts and re-encrypted keys
/// for the AP shared secret (RFC 2548 §2.4.2/§2.4.3; salts have MSB set and
/// are unique within an Access-Accept).
pub fn replace_mppe_keys(
    packet: &mut Packet,
    secret: &[u8],
    request_auth: &[u8; 16],
    recv: &[u8],
    send: &[u8],
) -> Result<(), String> {
    let mut salt = [0u8; MPPE_SALT_LEN];
    let mut salt2 = [0u8; MPPE_SALT_LEN];
    let rng = ring::rand::SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut salt)
        .map_err(|_| "RNG failure generating MPPE salt".to_string())?;
    ring::rand::SecureRandom::fill(&rng, &mut salt2)
        .map_err(|_| "RNG failure generating MPPE salt".to_string())?;
    salt[0] |= MPPE_SALT_FLAG;
    salt2[0] |= MPPE_SALT_FLAG;
    if salt2 == salt {
        salt2[1] ^= 0x01;
    }
    let recv_enc = encrypt_mppe_key(recv, salt, secret, request_auth)?;
    let send_enc = encrypt_mppe_key(send, salt2, secret, request_auth)?;
    remove_ms_mppe_keys(packet);
    packet.attrs.push(make_ms_vsa(MS_MPPE_RECV_KEY, &recv_enc));
    packet.attrs.push(make_ms_vsa(MS_MPPE_SEND_KEY, &send_enc));
    Ok(())
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut count = 0;
    for part in s.trim().split([':', '-']) {
        if count >= 6 {
            return None;
        }
        out[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count == 6 { Some(out) } else { None }
}

/// Test hook: hex-encode bytes (for comparing captured PMKs).
#[must_use] pub fn test_hex(b: &[u8]) -> String {
    hex(b)
}

fn hex(bytes: &[u8]) -> String {
    crate::dp_protocol::hex_encode(bytes)
}

pub(crate) fn bssid_from_called_station(s: &str) -> Option<[u8; 6]> {
    let mut colons = 0usize;
    let mut end = s.len();
    for (i, b) in s.bytes().enumerate() {
        if b == b':' {
            colons += 1;
            if colons == 6 {
                end = i;
                break;
            }
        }
    }
    if s[..end].matches(':').count() < 5 {
        return None;
    }
    parse_mac(&s[..end])
}

fn ssid_from_called_station_str(s: &str) -> Option<&str> {
    // Called-Station-Id: six MAC fields followed by ':' + SSID. The SSID may
    // itself contain colons, so take everything after the 6th colon.
    let mut colons = 0usize;
    for (i, b) in s.bytes().enumerate() {
        if b == b':' {
            colons += 1;
            if colons == 6 {
                return Some(&s[i + 1..]);
            }
        }
    }
    None
}

/// Extract SSID from Called-Station-Id (format: "AA-BB-CC-DD-EE-FF:SSID")
pub(crate) fn ssid_from_called_station(s: &str) -> Option<String> {
    ssid_from_called_station_str(s).map(str::to_string)
}

/// Collect the three identity attributes used by accept capture in one pass.
fn wire_attr_values(raw: &[u8]) -> (Option<&str>, Option<&str>, Option<&str>) {
    let (mut user, mut calling, mut called) = (None, None, None);
    if raw.len() < 20 {
        return (user, calling, called);
    }
    let mut pos = 20usize;
    while pos + 2 <= raw.len() {
        let t = raw[pos];
        let alen = raw[pos + 1] as usize;
        if alen < 2 || pos + alen > raw.len() {
            break;
        }
        let val = &raw[pos + 2..pos + alen];
        match t {
            ATTR_USER_NAME if user.is_none() => user = std::str::from_utf8(val).ok(),
            ATTR_CALLING_STATION_ID if calling.is_none() => calling = std::str::from_utf8(val).ok(),
            ATTR_CALLED_STATION_ID if called.is_none() => called = std::str::from_utf8(val).ok(),
            _ => {}
        }
        if user.is_some() && calling.is_some() && called.is_some() {
            break;
        }
        pos += alen;
    }
    (user, calling, called)
}

/// Derive a PMKID from PMK, AA (BSSID) and SPA (client MAC): 802.11-2020
/// §12.7.1.3, PMKID = Truncate-128(HMAC-SHA1-128(PMK, "PMK Name" || AA || SPA)).
#[must_use] pub fn derive_pmkid(pmk: &[u8], aa: &[u8; 6], spa: &[u8; 6]) -> [u8; 16] {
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

fn extract_msk_wire(
    raw: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
) -> Result<Option<MskPair>, String> {
    if raw.len() < 20 {
        return Ok(None);
    }
    let mut recv = None;
    let mut send = None;
    let mut pos = 20usize;
    while pos + 2 <= raw.len() {
        let typ = raw[pos];
        let alen = raw[pos + 1] as usize;
        if alen < 2 || pos + alen > raw.len() {
            return Err("bad radius attribute".into());
        }
        if typ == ATTR_VENDOR_SPECIFIC && alen >= 6 {
            let value = &raw[pos + 2..pos + alen];
            let vendor = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            if vendor == VENDOR_MICROSOFT {
                let mut sub = 4usize;
                while sub + 2 <= value.len() {
                    let st = value[sub];
                    let slen = value[sub + 1] as usize;
                    if slen < 2 || sub + slen > value.len() {
                        return Err("bad Microsoft VSA".into());
                    }
                    let v = &value[sub + 2..sub + slen];
                    if st == MS_MPPE_RECV_KEY {
                        recv = Some(decrypt_mppe_key(v, secret, request_auth)?);
                    } else if st == MS_MPPE_SEND_KEY {
                        send = Some(decrypt_mppe_key(v, secret, request_auth)?);
                    }
                    sub += slen;
                }
            }
        }
        pos += alen;
    }
    match (recv, send) {
        (Some(r), Some(s)) => Ok(Some((r, s))),
        (None, None) => Ok(None),
        _ => Err("incomplete MS-MPPE key pair".into()),
    }
}

/// Captured EAP key material from an Access-Accept: MSK first 256 bits =
/// PMK (802.11-2020 §12.7.1.3), second 256 bits = FT `XXKey` (§12.7.1.6).
pub struct CapturedPmk {
    pub pmk: [u8; 32],
    /// FT `XXKey` = second 256 bits of the MSK when the MSK carries them.
    pub xxkey: Option<[u8; 32]>,
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn capture_pmk_from_accept(
    packet: &Packet,
    request: &Packet,
    secret: &[u8],
    request_auth: &[u8; 16],
    store: &StateStore,
) -> Result<Option<CapturedPmk>, String> {
    let raw = request.encode();
    capture_pmk_from_accept_raw(packet, &raw, secret, request_auth, store)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn capture_pmk_from_accept_raw(
    packet: &Packet,
    request_raw: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
    store: &StateStore,
) -> Result<Option<CapturedPmk>, String> {
    let packet_raw = packet.encode();
    capture_pmk_from_accept_wire(&packet_raw, request_raw, secret, request_auth, store)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn capture_pmk_from_accept_wire(
    packet_raw: &[u8],
    request_raw: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
    store: &StateStore,
) -> Result<Option<CapturedPmk>, String> {
    capture_pmk_from_accept_wire_inner(
        packet_raw,
        request_raw,
        secret,
        request_auth,
        store,
        None,
    )
}

pub(crate) fn capture_pmk_from_accept_wire_staged(
    packet_raw: &[u8],
    request_raw: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
) -> Result<Option<CapturedPmk>, String> {
    capture_pmk_from_accept_wire_inner(
        packet_raw,
        request_raw,
        secret,
        request_auth,
        store,
        Some(batch),
    )
}

fn is_lower_colon_mac(s: &str) -> bool {
    s.len() == 17
        && s.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

fn capture_pmk_from_accept_wire_inner(
    packet_raw: &[u8],
    request_raw: &[u8],
    secret: &[u8],
    request_auth: &[u8; 16],
    store: &StateStore,
    batch: Option<&mut crate::StateBatch<'_>>,
) -> Result<Option<CapturedPmk>, String> {
    #[cfg(test)]
    let extract_t0 = crate::eap_relay::thread_cpu_ns();
    let extracted = extract_msk_wire(packet_raw, secret, request_auth)?;
    #[cfg(test)]
    crate::eap_relay::CAP_EXTRACT_NS.fetch_add(
        crate::eap_relay::thread_cpu_ns().saturating_sub(extract_t0),
        std::sync::atomic::Ordering::Relaxed,
    );
    let Some((mut recv, send)) = extracted else {
        return Ok(None);
    };
    recv.extend_from_slice(&send);
    let (req_user, req_calling, req_called) = wire_attr_values(request_raw);
    let (pkt_user, pkt_calling, pkt_called) = wire_attr_values(packet_raw);
    capture_pmk_from_msk_owned(
        recv,
        req_user, req_calling, req_called,
        pkt_user, pkt_calling, pkt_called,
        store, batch,
    )
}

/// Capture PMK from an Access-Accept whose MS-MPPE keys were already
/// decrypted, avoiding a second MSK extraction on the proxy hot path.
pub(crate) fn capture_pmk_from_accept_with_msk(
    packet: &Packet,
    request: &Packet,
    recv: &[u8],
    send: &[u8],
    store: &StateStore,
) -> Result<Option<CapturedPmk>, String> {
    let mut msk = Vec::with_capacity(recv.len() + send.len());
    msk.extend_from_slice(recv);
    msk.extend_from_slice(send);
    capture_pmk_from_msk_owned(
        msk,
        request.get_str(ATTR_USER_NAME),
        request.get_str(ATTR_CALLING_STATION_ID),
        request.get_str(ATTR_CALLED_STATION_ID),
        packet.get_str(ATTR_USER_NAME),
        packet.get_str(ATTR_CALLING_STATION_ID),
        packet.get_str(ATTR_CALLED_STATION_ID),
        store,
        None,
    )
}

fn capture_pmk_from_msk_owned(
    msk: Vec<u8>,
    req_user: Option<&str>,
    req_calling: Option<&str>,
    req_called: Option<&str>,
    pkt_user: Option<&str>,
    pkt_calling: Option<&str>,
    pkt_called: Option<&str>,
    store: &StateStore,
    mut batch: Option<&mut crate::StateBatch<'_>>,
) -> Result<Option<CapturedPmk>, String> {
    if msk.len() < 32 {
        return Err("MSK shorter than 32 bytes".into());
    }
    let mut pmk = [0u8; 32];
    pmk.copy_from_slice(&msk[..32]);
    let xxkey = if msk.len() >= 64 {
        let mut x = [0u8; 32];
        x.copy_from_slice(&msk[32..64]);
        Some(x)
    } else {
        None
    };
    let Some(client_s) = req_calling.or(pkt_calling) else {
        return Ok(Some(CapturedPmk { pmk, xxkey }));
    };
    let Some(client_mac) = parse_mac(client_s) else {
        return Ok(Some(CapturedPmk { pmk, xxkey }));
    };
    let called_station = req_called.or(pkt_called).unwrap_or("");
    let aa = bssid_from_called_station(called_station)
        .unwrap_or([0u8; 6]);
    let ssid = ssid_from_called_station_str(called_station).unwrap_or("");
    #[cfg(test)]
    let derive_t0 = crate::eap_relay::thread_cpu_ns();
    let pmkid = derive_pmkid(&pmk, &aa, &client_mac);
    #[cfg(test)]
    crate::eap_relay::CAP_DERIVE_NS.fetch_add(
        crate::eap_relay::thread_cpu_ns().saturating_sub(derive_t0),
        std::sync::atomic::Ordering::Relaxed,
    );
    let client_key_owned;
    let client_key: &str = if is_lower_colon_mac(client_s) {
        client_s
    } else {
        client_key_owned = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            client_mac[0], client_mac[1], client_mac[2], client_mac[3], client_mac[4], client_mac[5]
        );
        &client_key_owned
    };
    // Identities, in the two flavors that matter: the User-Name the RADIUS
    // server actually accepted, and the EAP outer identity from the original
    // Access-Request (often the anonymous identity, RFC 3748 §5.1).
    let radius_user = pkt_user.or(req_user).unwrap_or("");
    let outer_identity = req_user.or(pkt_user).unwrap_or("");
    let accept_now = now_ms();
    #[cfg(test)]
    let json_t0 = crate::eap_relay::thread_cpu_ns();
    if (!radius_user.is_empty() || !outer_identity.is_empty())
        && !store.identity_matches(client_key, radius_user, outer_identity, accept_now)
    {
        let identity = crate::IdentityRecord {
            radius_user: (!radius_user.is_empty()).then(|| radius_user.to_string()),
            outer_identity: (!outer_identity.is_empty()).then(|| outer_identity.to_string()),
        };
        let expires = Some(accept_now + 7 * crate::DAY_MS);
        if let Some(b) = batch.as_deref_mut() {
            b.set_identity_record(client_key, identity, expires);
        } else {
            store.set_identity_record(client_key, identity, expires);
        }
    }
    // Mark that a full RADIUS/EAP authentication just completed for this
    // client. The 4-way-handshake verifier compares this timestamp with the
    // current M1 to distinguish full EAP from cached-PMKSA OKC.
    let eap_expires = Some(accept_now + crate::DAY_MS);
    // Key by (client, ssid): the PMK is scoped to the SSID it authenticated against.
    // Same SSID on different APs → same PMK, different PMKID (derived per-AP).
    let pmk_expires = Some(accept_now + crate::FT_KEY_LIFETIME_MS);
    let record = crate::PmkRecord { pmk, msk, pmkid };
    if let Some(b) = batch {
        b.set_eap_auth_at(client_key, accept_now, eap_expires);
        b.set_pmk_record(client_key, ssid, record, pmk_expires);
    } else {
        store.set_eap_auth_at(client_key, accept_now, eap_expires);
        store.set_pmk_record(client_key, ssid, record, pmk_expires);
    }
    #[cfg(test)]
    crate::eap_relay::CAP_JSON_NS.fetch_add(
        crate::eap_relay::thread_cpu_ns().saturating_sub(json_t0),
        std::sync::atomic::Ordering::Relaxed,
    );
    Ok(Some(CapturedPmk { pmk, xxkey }))
}


/// Map an RFC 2866 §5.10 Acct-Terminate-Cause integer to its canonical
/// name. Unknown values are preserved as decimal text instead of being
/// decoded as UTF-8 bytes.
#[must_use]
pub(crate) fn terminate_cause_name(code: u32) -> String {
    match code {
        1 => "User Request".into(),
        2 => "Lost Carrier".into(),
        3 => "Lost Service".into(),
        4 => "Idle Timeout".into(),
        5 => "Session Timeout".into(),
        6 => "Admin Reset".into(),
        7 => "Admin Reboot".into(),
        8 => "Port Error".into(),
        9 => "NAS Error".into(),
        10 => "NAS Request".into(),
        11 => "NAS Reboot".into(),
        12 => "Port Unneeded".into(),
        13 => "Port Preempted".into(),
        14 => "Port Suspended".into(),
        15 => "Service Unavailable".into(),
        16 => "Callback".into(),
        17 => "User Error".into(),
        18 => "Host Request".into(),
        other => other.to_string(),
    }
}

/// Best-effort presence record from RADIUS accounting: Start/Stop/Interim
/// for a client (RFC 2866 §4.1/§5.1), stored in live state (synced to the
/// peer controller) and usable for session timelines. Returns the status type
/// when a record was written.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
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
        .get(ATTR_ACCT_STATUS_TYPE)
        .filter(|v| v.len() == 4)
        .map_or(0, |v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
    let status = match status_code {
        ACCT_STATUS_START => "Start",
        ACCT_STATUS_STOP => "Stop",
        ACCT_STATUS_INTERIM_UPDATE => "Interim-Update",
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
            Some(v) if v.len() == 4 => u64::from(u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
            _ => 0,
        }
    };
    let input = u32_be(packet.get(ATTR_ACCT_INPUT_OCTETS));
    let output = u32_be(packet.get(ATTR_ACCT_OUTPUT_OCTETS));
    fields.insert("input_octets".into(), serde_json::json!(input));
    fields.insert("output_octets".into(), serde_json::json!(output));
    let session_time = u32_be(packet.get(ATTR_ACCT_SESSION_TIME));
    fields.insert("session_time_s".into(), serde_json::json!(session_time));
    if let Some(v) = packet.get(ATTR_ACCT_TERMINATE_CAUSE).filter(|v| v.len() == 4) {
        let code = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
        fields.insert(
            "terminate_cause".into(),
            serde_json::json!(terminate_cause_name(code)),
        );
    }
    store.set_local(
        StateKey::UserField { client: client.clone(), field: "radius_session".into() },
        serde_json::Value::Object(fields),
        Some(now_ms() + crate::DAY_MS),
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
        replace_mppe_keys(&mut resp, upstream, &req_auth, &recv, &send).unwrap();
        let (r, s) = extract_msk(&resp, upstream, &req_auth).unwrap().unwrap();
        assert_eq!(r, recv);
        assert_eq!(s, send);
        replace_mppe_keys(&mut resp, ap, &req_auth, &r, &s).unwrap();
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

    #[test]
    fn accounting_presence_ignores_short_status_attribute() {
        let store = std::sync::Arc::new(StateStore::new("test"));
        let mut req = Packet {
            code: ACCOUNTING_REQUEST,
            id: 4,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(ATTR_USER_NAME, b"alice".to_vec());
        req.add(ATTR_CALLING_STATION_ID, b"aa:bb:cc:dd:ee:ff".to_vec());
        req.add(ATTR_ACCT_STATUS_TYPE, vec![1]);
        assert_eq!(accounting_presence(&req, &store).unwrap(), None);
    }

    #[test]
    fn encrypt_mppe_key_validates_length_and_decrypts() {
        let secret = b"secret";
        let auth = [0x33u8; 16];
        let salt = [0x91u8, 0x22];
        let key = [0x5au8; 32];
        let enc = encrypt_mppe_key(&key, salt, secret, &auth).unwrap();
        assert_eq!(decrypt_mppe_key(&enc, secret, &auth).unwrap(), key);
        assert!(encrypt_mppe_key(&[], salt, secret, &auth).is_err());
        assert!(encrypt_mppe_key(&[0u8; 256], salt, secret, &auth).is_err());
    }

    #[test]
    fn accounting_request_wire_uses_rfc2866_delay_and_terminate_cause() {
        assert_eq!(ATTR_ACCT_DELAY_TIME, 41);
        let wire = encode_accounting_request(
            7, ACCT_STATUS_STOP, "sess-1", "alice", "calling", "called", "nas",
            42, 10, 20, Some(4), 7, b"secret",
        );
        let p = Packet::parse(&wire).unwrap();
        assert_eq!(p.get(ATTR_ACCT_DELAY_TIME), Some(&7u32.to_be_bytes()[..]));
        assert_eq!(p.get(ATTR_ACCT_TERMINATE_CAUSE), Some(&4u32.to_be_bytes()[..]));
        assert!(verify_request_authenticator(&p, b"secret"));
        assert!(p.get(104).is_none());
    }

    #[tokio::test]
    async fn accounting_presence_decodes_terminate_cause_integer() {
        use crate::StateStore;
        let store = std::sync::Arc::new(StateStore::new("test"));
        let mut req = Packet {
            code: ACCOUNTING_REQUEST,
            id: 5,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(ATTR_USER_NAME, b"alice".to_vec());
        req.add(ATTR_CALLING_STATION_ID, b"aa:bb:cc:dd:ee:ff".to_vec());
        req.add(ATTR_ACCT_STATUS_TYPE, [0, 0, 0, 2].to_vec());
        req.add(ATTR_ACCT_SESSION_ID, b"s-2".to_vec());
        req.add(ATTR_ACCT_TERMINATE_CAUSE, [0, 0, 0, 4].to_vec());
        assert_eq!(accounting_presence(&req, &store).unwrap(), Some("Stop"));
        let key = StateKey::UserField {
            client: "aa:bb:cc:dd:ee:ff".into(),
            field: "radius_session".into(),
        };
        let stored = store.get(&key, crate::now_ms()).unwrap();
        assert_eq!(stored["terminate_cause"], "Idle Timeout");
        // Unknown cause codes stay numeric rather than becoming UTF-8 garbage.
        assert_eq!(terminate_cause_name(999), "999");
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
        let enc3 = |v: u32, t: u8| {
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

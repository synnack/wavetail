//! Control-plane ↔ dataplane-worker protocol types, client-shard hashing, and
//! the classic-BPF fanout program used to steer uplink raw frames to shards.

use serde::{Deserialize, Serialize};

/// Stable 16-bit client flow hash. The AP raw hook writes the same 16-bit
/// hash into every chunk of a chunked raw frame; the fanout BPF program
/// computes it from the 802.11 client MAC for unchunked frames. Mixing two
/// MAC words with multiply/xor-fold avoids the old 8-bit XOR skew at high
/// shard counts while staying cheap in classic BPF.
#[inline]
#[must_use] pub fn shard_hash_mac(mac: &[u8; 6]) -> u16 {
    let a = u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let b = u32::from(u16::from_be_bytes([mac[4], mac[5]]));
    let h = (a ^ b).wrapping_mul(0x0100_0193);
    (((h >> 16) ^ h) & 0xffff) as u16
}

#[inline]
#[must_use] pub fn shard_for_mac(mac: &[u8; 6], shards: usize) -> usize {
    if shards <= 1 {
        0
    } else {
        (shard_hash_mac(mac) as usize) % shards
    }
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn hex_encode_into(bytes: &[u8], out: &mut Vec<u8>) {
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize]);
        out.push(HEX_DIGITS[(b & 0x0f) as usize]);
    }
}

#[must_use] pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    hex_encode_into(bytes, &mut out);
    // Every byte pushed came from HEX_DIGITS, so the buffer is valid UTF-8.
    unsafe { String::from_utf8_unchecked(out) }
}

#[must_use] pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for chunk in b.chunks_exact(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CryptoEntry {
    /// Client MAC in `aa:bb:...` form.
    pub mac: String,
    /// `open`, `ccmp`, or `gcmp`.
    pub kind: String,
    /// TK hex for ccmp/gcmp, empty for open.
    pub tk: String,
    /// BSSID/AA in `aa:bb:...` form.
    pub aa: String,
    /// Effective per-client VLAN (0 = default split-MAC PVID).
    #[serde(default)]
    pub vlan: u16,
    #[serde(default = "default_raw_chunk_size")]
    pub raw_chunk_size: u16,
    pub expires_at_ms: u64,
}

fn default_raw_chunk_size() -> u16 { crate::splitmac::MAX_RAW_CHUNK as u16 }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum WorkerMsg {
    Hello { shard: usize },
    Ready { shard: usize },
    Octets { entries: Vec<(String, u64, u64)> },
    Eapol { raw: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum CtrlMsg {
    Ifaces { gen: u64, active: Vec<(String, i32)> },
    Crypto { entries: Vec<CryptoEntry> },
    CryptoDelta {
        entries: Vec<CryptoEntry>,
        removed: Vec<String>,
    },
    Acl {
        roles: Vec<(String, crate::fleet::ClientRoleConfig)>,
        clients: Vec<(String, String)>,
    },
    AclDelta {
        clients: Vec<(String, Option<String>)>,
    },
    Shutdown,
}

/// Classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD: u16 = 0x00;
const BPF_MISC: u16 = 0x07;
const BPF_TAX: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_B: u16 = 0x10;
const BPF_H: u16 = 0x08;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_K: u16 = 0x00;
const BPF_IMM: u16 = 0x00;
const BPF_X: u16 = 0x08;
const BPF_A: u16 = 0x10;
const BPF_XOR: u16 = 0xa0;
const BPF_MOD: u16 = 0x90;
const BPF_MUL: u16 = 0x20;
const BPF_AND: u16 = 0x50;
const BPF_RSH: u16 = 0x70;
const BPF_JSET: u16 = 0x40;
const BPF_JEQ: u16 = 0x10;
const BPF_JA: u16 = 0x00;

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Build the classic-BPF fanout program for one shard. The program returns the
/// client's shard index:
///   * chunked raw frame: 16-bit flow hash at Ethernet offsets 14+4..14+5;
///   * `ToDS` 802.11 data: mixed hash of addr2 (Ethernet offsets 14+10..14+15);
///   * `FromDS` 802.11 data: mixed hash of addr1 (Ethernet offsets 14+4..14+9);
///   * otherwise shard 0.
///
/// Address/ToDS/FromDS field offsets follow 802.11-2020 §9.2.4.1.4/§9.2.4.3.
/// # Panics
///
/// Panics if an internal invariant is violated.
#[must_use] pub fn build_fanout_cbpf(shards: u32) -> Vec<SockFilter> {
    let shards = shards.max(1);
    let mut out: Vec<SockFilter> = Vec::new();
    let mut labels: std::collections::HashMap<&'static str, usize> = std::collections::HashMap::new();
    let mut fixups: Vec<(usize, &'static str, &'static str)> = Vec::new();
    macro_rules! emit_i { ($code:expr, $k:expr) => { out.push(insn($code, 0, 0, $k)) }; }
    macro_rules! emit_jmp { ($code:expr, $k:expr, $jt:expr, $jf:expr) => {{
        let idx = out.len();
        out.push(insn($code, 0, 0, $k));
        fixups.push((idx, $jt, $jf));
    }}; }
    macro_rules! emit_ja { ($target:expr) => {{
        let idx = out.len();
        out.push(insn(BPF_JMP | BPF_JA, 0, 0, 0));
        fixups.push((idx, $target, $target));
    }}; }
    macro_rules! set_label { ($name:expr) => {{ labels.insert($name, out.len()); }}; }

    macro_rules! emit_mac_hash {
        ($base:expr) => {{
            emit_i!(BPF_LD | BPF_W | BPF_ABS, $base);
            emit_i!(BPF_MISC | BPF_TAX, 0);
            emit_i!(BPF_LD | BPF_H | BPF_ABS, $base + 4);
            emit_i!(BPF_ALU | BPF_XOR | BPF_X, 0);
            emit_i!(BPF_ALU | BPF_MUL | BPF_K, 0x0100_0193);
            emit_i!(BPF_MISC | BPF_TAX, 0);
            emit_i!(BPF_ALU | BPF_RSH | BPF_K, 16);
            emit_i!(BPF_ALU | BPF_XOR | BPF_X, 0);
            emit_i!(BPF_ALU | BPF_AND | BPF_K, 0xffff);
        }};
    }

    // if raw[0]=='W' && raw[1]=='C' -> chunked path (16-bit flow at 18..19)
    emit_i!(BPF_LD | BPF_B | BPF_ABS, 14);
    emit_jmp!(BPF_JMP | BPF_JEQ | BPF_K, 0x57, "check_c1", "normal");
    set_label!("check_c1");
    emit_i!(BPF_LD | BPF_B | BPF_ABS, 15);
    emit_jmp!(BPF_JMP | BPF_JEQ | BPF_K, 0x43, "chunked", "normal");

    set_label!("chunked");
    emit_i!(BPF_LD | BPF_H | BPF_ABS, 18);
    emit_ja!("finish");

    set_label!("normal");
    // fc byte at Ethernet offset 14+1 = 15
    emit_i!(BPF_LD | BPF_B | BPF_ABS, 15);
    emit_jmp!(BPF_JMP | BPF_JSET | BPF_K, 0x01, "tod_s", "from_ds_check");

    set_label!("tod_s");
    // addr2 at raw offset 10..15 => Ethernet 24..29
    emit_mac_hash!(24);
    emit_ja!("finish");

    set_label!("from_ds_check");
    emit_i!(BPF_LD | BPF_B | BPF_ABS, 15);
    emit_jmp!(BPF_JMP | BPF_JSET | BPF_K, 0x02, "from_ds", "default");
    set_label!("from_ds");
    // addr1 at raw offset 4..9 => Ethernet 18..23
    emit_mac_hash!(18);
    emit_ja!("finish");

    set_label!("default");
    emit_i!(BPF_LD | BPF_IMM, 0);
    emit_ja!("finish");

    set_label!("finish");
    emit_i!(BPF_ALU | BPF_MOD | BPF_K, shards);
    emit_i!(BPF_RET | BPF_A, 0);

    for (idx, jt, jf) in fixups {
        let target_true = *labels.get(jt).expect("jt label");
        let target_false = *labels.get(jf).expect("jf label");
        if jt == jf {
            let off = target_true.saturating_sub(idx + 1);
            out[idx].k = off as u32;
        } else {
            let off_t = target_true.saturating_sub(idx + 1);
            let off_f = target_false.saturating_sub(idx + 1);
            out[idx].jt = u8::try_from(off_t).expect("jt offset");
            out[idx].jf = u8::try_from(off_f).expect("jf offset");
        }
    }
    out
}
/// Attach a classic-BPF fanout program to an `AF_PACKET` socket. On kernels
/// without `PACKET_FANOUT_CBPF` support this returns false and the caller can
/// fall back to a per-socket accept filter.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn attach_packet_fanout_cbpf(
    fd: libc::c_int,
    fanout_id: u16,
    shards: u32,
) -> std::io::Result<()> {
    let prog = build_fanout_cbpf(shards);
    let val: libc::c_int =
        libc::c_int::from(fanout_id) | ((6 /* PACKET_FANOUT_CBPF */) << 16);
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_FANOUT,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            22, // PACKET_FANOUT_DATA
            (&raw const fprog).cast::<libc::c_void>(),
            std::mem::size_of_val(&fprog) as libc::socklen_t,
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        // Another shard may already have attached the identical program to
        // the shared fanout group.
        if matches!(e.raw_os_error(), Some(16 | 17)) {
            return Ok(());
        }
        return Err(e);
    }
    Ok(())
}

/// Per-socket accept filter fallback: accept only frames whose shard matches.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn attach_accept_filter(fd: libc::c_int, shards: u32, shard: u32) -> std::io::Result<()> {
    let mut prog = build_fanout_cbpf(shards);
    // Replace the final MOD/RET pair with comparison + accept/reject.
    let n = prog.len();
    // Last two instructions are MOD shards; RET A.
    prog.truncate(n - 2);
    let shards = shards.max(1);
    prog.push(insn(BPF_ALU | BPF_MOD | BPF_K, 0, 0, shards));
    prog.push(insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, shard));
    prog.push(insn(BPF_RET | BPF_K, 0, 0, 0));
    prog.push(insn(BPF_RET | BPF_K, 0, 0, 0xffff_ffff));
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            26, // SO_ATTACH_FILTER
            (&raw const fprog).cast::<libc::c_void>(),
            std::mem::size_of_val(&fprog) as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tiny classic-BPF evaluator covering the opcodes used by our program.
    fn eval(prog: &[SockFilter], packet: &[u8]) -> u32 {
        let mut accumulator: u32 = 0;
        let mut x_reg: u32 = 0;
        let mut pc = 0usize;
        while pc < prog.len() {
            let filter = prog[pc];
            let class = filter.code & 0x07;
            match class {
                BPF_LD => {
                    let size = filter.code & 0x18;
                    if filter.code & 0xe0 == BPF_ABS {
                        let mut bytes = [0u8; 4];
                        let width = match size {
                            BPF_B => 1,
                            0x08 => 2,
                            _ => 4,
                        };
                        for (offset, byte) in bytes.iter_mut().enumerate().take(width) {
                            if let Some(byte_value) = packet.get(filter.k as usize + offset) {
                                *byte = *byte_value;
                            }
                        }
                        accumulator = match width {
                            1 => u32::from(bytes[0]),
                            2 => u32::from(u16::from_be_bytes([bytes[0], bytes[1]])),
                            _ => u32::from_be_bytes(bytes),
                        };
                    } else {
                        accumulator = filter.k;
                    }
                }
                BPF_MISC => {
                    if filter.code & 0x80 == 0 {
                        x_reg = accumulator;
                    } else {
                        accumulator = x_reg;
                    }
                }
                BPF_ALU => {
                    let operand = if filter.code & 0x08 == 0 { filter.k } else { x_reg };
                    match filter.code & 0xf0 {
                        BPF_XOR => accumulator ^= operand,
                        BPF_MOD => accumulator %= operand,
                        BPF_MUL => accumulator = accumulator.wrapping_mul(operand),
                        BPF_AND => accumulator &= operand,
                        BPF_RSH => accumulator = accumulator.wrapping_shr(operand),
                        _ => panic!("alu op"),
                    }
                }
                BPF_JMP => match filter.code & 0xf0 {
                    BPF_JA => {
                        pc += 1 + filter.k as usize;
                        continue;
                    }
                    BPF_JEQ => {
                        let operand = if filter.code & 0x08 == 0 { filter.k } else { x_reg };
                        pc += 1 + if accumulator == operand { filter.jt as usize } else { filter.jf as usize };
                        continue;
                    }
                    BPF_JSET => {
                        let operand = if filter.code & 0x08 == 0 { filter.k } else { x_reg };
                        pc += 1 + if accumulator & operand != 0 { filter.jt as usize } else { filter.jf as usize };
                        continue;
                    }
                    _ => panic!("jmp op"),
                },
                BPF_RET => return if filter.code & 0x18 == BPF_A { accumulator } else { filter.k },
                _ => panic!("op {}", filter.code),
            }
            pc += 1;
        }
        panic!("fell off program");
    }

    #[test]
    fn shard_hash_matches_cbpf_for_tods_fromds_and_chunks() {
        let shards = 5u32;
        let prog = build_fanout_cbpf(shards);
        let client = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let expect = shard_for_mac(&client, shards as usize) as u32;

        // Ethernet + ToDS QoS data frame: addr1=bssid, addr2=client.
        let mut tods = vec![0u8; 14 + 40];
        tods[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        tods[14] = 0x88;
        tods[15] = 0x01;
        tods[14 + 4..14 + 10].copy_from_slice(&bssid);
        tods[14 + 10..14 + 16].copy_from_slice(&client);
        assert_eq!(eval(&prog, &tods), expect);

        // FromDS: addr1=client, addr2=bssid.
        let mut fromds = tods.clone();
        fromds[15] = 0x02;
        fromds[14 + 4..14 + 10].copy_from_slice(&client);
        fromds[14 + 10..14 + 16].copy_from_slice(&bssid);
        assert_eq!(eval(&prog, &fromds), expect);

        // Chunked frame: magic 'WC' at raw offset 0, 16-bit flow at 4..5.
        let mut chunk = vec![0u8; 14 + 20];
        chunk[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        chunk[14] = 0x57;
        chunk[15] = 0x43;
        chunk[14 + 4..14 + 6].copy_from_slice(&shard_hash_mac(&client).to_be_bytes());
        assert_eq!(eval(&prog, &chunk), expect);

        // Accept-filter fallback rejects other shards and accepts ours.
        let mut accept = build_fanout_cbpf(shards);
        let n = accept.len();
        accept.truncate(n - 2);
        accept.push(insn(BPF_ALU | BPF_MOD | BPF_K, 0, 0, shards));
        accept.push(insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, expect));
        accept.push(insn(BPF_RET | BPF_K, 0, 0, 0));
        accept.push(insn(BPF_RET | BPF_K, 0, 0, 0xffff_ffff));
        assert_eq!(eval(&accept, &tods), 0xffff_ffff);
        let mut other = tods.clone();
        other[14 + 10] ^= 0xff;
        // Not guaranteed to differ mod 5, just assert it returns one of the two.
        let r = eval(&accept, &other);
        assert!(r == 0 || r == 0xffff_ffff);
    }

    #[test]
    fn shard_hash_distributes_mac_ranges_evenly() {
        for shards in [7usize, 15, 26, 31] {
            let mut counts = vec![0usize; shards];
            for hi in 0..=255u8 {
                for lo in 0..=255u8 {
                    let mac = [0x02, 0xaa, 0xbb, 0x00, hi, lo];
                    counts[shard_for_mac(&mac, shards)] += 1;
                }
            }
            let total: usize = counts.iter().sum();
            let expected = total / shards;
            let min = *counts.iter().min().unwrap();
            let max = *counts.iter().max().unwrap();
            assert!(max - min <= expected / 5,
                "shards={shards} counts min={min} max={max} expected={expected}");
        }
    }

    #[test]
    fn protocol_roundtrip_and_hex() {
        let raw = vec![1u8, 2, 3, 0xfe, 0xff];
        assert_eq!(hex_decode(&hex_encode(&raw)).unwrap(), raw);
        let msg = WorkerMsg::Eapol { raw: hex_encode(&raw) };
        let line = serde_json::to_string(&msg).unwrap();
        let back: WorkerMsg = serde_json::from_str(&line).unwrap();
        match back {
            WorkerMsg::Eapol { raw } => assert_eq!(raw, hex_encode(&[1, 2, 3, 0xfe, 0xff])),
            _ => panic!("wrong variant"),
        }
        let ctrl = CtrlMsg::Ifaces { gen: 3, active: vec![("gre-eth0.100".into(), 7)] };
        let line = serde_json::to_string(&ctrl).unwrap();
        let back: CtrlMsg = serde_json::from_str(&line).unwrap();
        match back {
            CtrlMsg::Ifaces { gen, active } => {
                assert_eq!(gen, 3);
                assert_eq!(active, vec![("gre-eth0.100".into(), 7)]);
            }
            _ => panic!("wrong variant"),
        }
    }
}

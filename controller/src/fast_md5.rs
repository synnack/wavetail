//! Thin MD5 wrapper over OpenSSL's assembly-accelerated implementation.
//! Only the RADIUS hot path uses MD5; the FFI surface is limited to the
//! stable `MD5_CTX` layout and the three MD5_* entry points.
//! Algorithm per RFC 1321 §3/§4 (MD5 message-digest algorithm); used by
//! RADIUS authenticators/Message-Authenticator (RFC 2865 §3, RFC 3579 §3.2).

use std::ffi::c_void;
use std::os::raw::{c_int, c_uchar};

#[repr(C)]
#[derive(Clone, Copy)]
struct Md5Ctx {
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    nl: u32,
    nh: u32,
    data: [u32; 16],
    num: u32,
}

#[link(name = "crypto")]
extern "C" {
    fn MD5_Init(ctx: *mut Md5Ctx) -> c_int;
    fn MD5_Update(ctx: *mut Md5Ctx, data: *const c_void, len: usize) -> c_int;
    fn MD5_Final(md: *mut c_uchar, ctx: *mut Md5Ctx) -> c_int;
}

#[derive(Clone, Copy)]
pub struct Md5 {
    ctx: Md5Ctx,
}

/// Incremental MD5 hasher (RFC 1321 §4 MD5Init/MD5Update/MD5Final).
impl Md5 {
    #[must_use] pub fn new() -> Self {
        let mut ctx = Md5Ctx {
            a: 0,
            b: 0,
            c: 0,
            d: 0,
            nl: 0,
            nh: 0,
            data: [0; 16],
            num: 0,
        };
        let ok = unsafe { MD5_Init(&mut ctx) };
        debug_assert_eq!(ok, 1);
        Self { ctx }
    }

    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let ok = unsafe { MD5_Update(&mut self.ctx, data.as_ptr().cast::<c_void>(), data.len()) };
        debug_assert_eq!(ok, 1);
    }

    #[must_use] pub fn finalize(mut self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let ok = unsafe { MD5_Final(out.as_mut_ptr(), &mut self.ctx) };
        debug_assert_eq!(ok, 1);
        out
    }
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::Md5;

    fn hex(bytes: &[u8]) -> String {
        crate::dp_protocol::hex_encode(bytes)
    }

    #[test]
    fn md5_rfc1321_vectors_and_chunking() {
        assert_eq!(hex(&Md5::new().finalize()), "d41d8cd98f00b204e9800998ecf8427e");
        let mut h = Md5::new();
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(hex(&h.finalize()), "900150983cd24fb0d6963f7d28e17f72");
        let mut h = Md5::new();
        h.update(b"message digest");
        assert_eq!(hex(&h.finalize()), "f96b697d7cb7938d525a2f31aaf161d0");
    }

    #[test]
    fn md5_ctx_layout_matches_openssl_header() {
        assert_eq!(std::mem::size_of::<super::Md5Ctx>(), 92);
        assert_eq!(std::mem::align_of::<super::Md5Ctx>(), 4);
    }
}

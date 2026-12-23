//! Elliptic-curve sums done on the computer: checking signatures, session keys,
//! and the practice card's own keys.

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

const BAD: Error = Error::BadData("curve point");

macro_rules! on_curve {
    ($curve:expr, $c:ident => $body:expr) => {
        match $curve {
            Curve::P256 => {
                use p256 as $c;
                $body
            }
            Curve::P384 => {
                use p384 as $c;
                $body
            }
            Curve::P521 => {
                use p521 as $c;
                $body
            }
        }
    };
}

/// P-384 itself: field, the two numbers, base point, order and cofactor.
pub(crate) const P384_NUMBERS: [&[u8]; 6] = [
    &hex(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF") as &[u8; 48],
    &hex(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC") as &[u8; 48],
    &hex(b"B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF") as &[u8; 48],
    &hex(b"04AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB73617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F") as &[u8; 97],
    &hex(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973") as &[u8; 48],
    &[0, 1],
];

const fn hex<const N: usize>(text: &[u8]) -> [u8; N] {
    const fn digit(c: u8) -> u8 {
        if c <= b'9' { c - b'0' } else { c - b'A' + 10 }
    }
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = digit(text[i * 2]) << 4 | digit(text[i * 2 + 1]);
        i += 1;
    }
    out
}

impl Curve {
    pub const ALL: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

    pub fn bits(self) -> usize {
        match self {
            Curve::P256 => 256,
            Curve::P384 => 384,
            Curve::P521 => 521,
        }
    }

    /// Bytes in one coordinate, and in each half of a signature.
    pub fn size(self) -> usize {
        self.bits().div_ceil(8)
    }

    /// The curve's name as programs pass it: an encoded object identifier.
    pub fn params(self) -> &'static [u8] {
        match self {
            Curve::P256 => &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
            Curve::P384 => &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22],
            Curve::P521 => &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23],
        }
    }

    pub fn from_params(der: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.params() == der)
    }

    pub(crate) fn has_field(self, field: &[u8]) -> bool {
        let field = &field[field.iter().take_while(|b| **b == 0).count()..];
        match self {
            Curve::P256 => field == hex::<32>(b"FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
            Curve::P384 => field == P384_NUMBERS[0],
            Curve::P521 => field.len() == 66 && field[0] == 1 && field[1..].iter().all(|b| *b == 0xFF),
        }
    }

    /// A new private number and its public point (0x04, X, Y).
    pub fn generate(self) -> Result<(Vec<u8>, Vec<u8>)> {
        loop {
            let mut secret = crate::crypto::random(self.size())?;
            if self == Curve::P521 {
                secret[0] &= 1;
            }
            // Numbers outside the curve's range are rare; draw again.
            if let Ok(point) = self.public(&secret) {
                return Ok((secret, point));
            }
        }
    }

    pub fn public(self, secret: &[u8]) -> Result<Vec<u8>> {
        on_curve!(self, c => {
            use c::elliptic_curve::sec1::ToSec1Point;
            let k = c::SecretKey::from_slice(secret).map_err(|_| BAD)?;
            Ok(k.public_key().to_sec1_point(false).as_bytes().to_vec())
        })
    }

    /// Signs a digest; the answer is the two numbers side by side.
    pub fn sign(self, secret: &[u8], digest: &[u8]) -> Result<Vec<u8>> {
        on_curve!(self, c => {
            use c::ecdsa::signature::hazmat::PrehashSigner;
            let k = c::ecdsa::SigningKey::from_slice(secret).map_err(|_| BAD)?;
            let s: c::ecdsa::Signature = k.sign_prehash(&self.fill(digest)).map_err(|_| BAD)?;
            Ok(s.to_bytes().to_vec())
        })
    }

    pub fn verify(self, point: &[u8], digest: &[u8], sig: &[u8]) -> bool {
        on_curve!(self, c => {
            use c::ecdsa::signature::hazmat::PrehashVerifier;
            let Ok(k) = c::ecdsa::VerifyingKey::from_sec1_bytes(point) else { return false };
            let Ok(s) = c::ecdsa::Signature::from_slice(sig) else { return false };
            k.verify_prehash(&self.fill(digest), &s).is_ok()
        })
    }

    /// The shared secret two keys agree on.
    pub fn agree(self, secret: &[u8], point: &[u8]) -> Result<Vec<u8>> {
        on_curve!(self, c => {
            let k = c::SecretKey::from_slice(secret).map_err(|_| BAD)?;
            let p = c::PublicKey::from_sec1_bytes(point).map_err(|_| BAD)?;
            let z = c::elliptic_curve::ecdh::diffie_hellman(k.to_nonzero_scalar(), p.as_affine());
            Ok(z.raw_secret_bytes().to_vec())
        })
    }

    /// Zeros in front, so short data still counts as the same number.
    fn fill(self, digest: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; self.size().saturating_sub(digest.len())];
        v.extend_from_slice(digest);
        v
    }
}

/// Two numbers side by side, from the nested form cards answer with.
pub fn raw_signature(der: &[u8], size: usize) -> Result<Vec<u8>> {
    let bad = Error::BadData("signature format");
    let mut at = match der {
        [0x30, 0x81, ..] => 3,
        [0x30, ..] => 2,
        _ => return Err(bad),
    };
    let mut out = Vec::with_capacity(size * 2);
    for _ in 0..2 {
        let len = match der.get(at..at + 2) {
            Some([0x02, n]) => *n as usize,
            _ => return Err(bad),
        };
        let num = der.get(at + 2..at + 2 + len).ok_or(bad.clone())?;
        let num = &num[num.iter().take_while(|b| **b == 0).count()..];
        if num.len() > size {
            return Err(bad);
        }
        out.resize(out.len() + size - num.len(), 0);
        out.extend_from_slice(num);
        at += 2 + len;
    }
    Ok(out)
}

/// The nested form of a signature (for the practice card).
pub(crate) fn der_signature(raw: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for half in raw.chunks(raw.len() / 2) {
        let num = &half[half.iter().take_while(|b| **b == 0).count().min(half.len() - 1)..];
        let pad = num[0] & 0x80 != 0;
        body.extend([0x02, num.len() as u8 + pad as u8]);
        if pad {
            body.push(0);
        }
        body.extend_from_slice(num);
    }
    let mut out = vec![0x30];
    if body.len() > 0x7F {
        out.push(0x81);
    }
    out.push(body.len() as u8);
    out.extend(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curves_sign_and_agree() {
        for c in Curve::ALL {
            let (a, pa) = c.generate().unwrap();
            let (b, pb) = c.generate().unwrap();
            assert_eq!(c.agree(&a, &pb).unwrap(), c.agree(&b, &pa).unwrap());
            let sig = c.sign(&a, &[7; 20]).unwrap();
            assert!(c.verify(&pa, &[7; 20], &sig));
            assert!(!c.verify(&pa, &[8; 20], &sig));
            assert!(!c.verify(&pb, &[7; 20], &sig));
            assert_eq!(raw_signature(&der_signature(&sig), c.size()).unwrap(), sig);
        }
        assert!(raw_signature(&[0x30, 2, 2, 9], 32).is_err());
    }
}

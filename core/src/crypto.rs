//! Hashing, signature padding and signature checking.

use crate::error::{Error, Result};
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PublicKey};

pub use digest::DynDigest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Md5,
    Sha1,
    Ripemd160,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn len(self) -> usize {
        match self {
            Hash::Md5 => 16,
            Hash::Sha1 | Hash::Ripemd160 => 20,
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    pub fn is_empty(self) -> bool {
        false
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let mut h = self.start();
        h.update(data);
        h.finalize().to_vec()
    }

    /// For data that arrives in pieces.
    pub fn start(self) -> Box<dyn DynDigest + Send> {
        match self {
            Hash::Md5 => Box::new(md5::Md5::default()),
            Hash::Sha1 => Box::new(sha1::Sha1::default()),
            Hash::Ripemd160 => Box::new(ripemd::Ripemd160::default()),
            Hash::Sha224 => Box::new(sha2::Sha224::default()),
            Hash::Sha256 => Box::new(sha2::Sha256::default()),
            Hash::Sha384 => Box::new(sha2::Sha384::default()),
            Hash::Sha512 => Box::new(sha2::Sha512::default()),
        }
    }

    fn prefix(self) -> &'static [u8] {
        match self {
            Hash::Md5 => &[
                0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
                0x05, 0x00, 0x04, 0x10,
            ],
            Hash::Ripemd160 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24, 0x03, 0x02, 0x01, 0x05, 0x00, 0x04, 0x14,
            ],
            Hash::Sha224 => &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x04, 0x05, 0x00, 0x04, 0x1c,
            ],
            Hash::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
            ],
            Hash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Hash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Hash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

/// Signature types offered to other apps, named as in JSON Web Signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Pkcs1(Hash),
    Pss(Hash),
}

impl Algorithm {
    pub const ALL: [(&'static str, Algorithm); 6] = [
        ("RS256", Algorithm::Pkcs1(Hash::Sha256)),
        ("RS384", Algorithm::Pkcs1(Hash::Sha384)),
        ("RS512", Algorithm::Pkcs1(Hash::Sha512)),
        ("PS256", Algorithm::Pss(Hash::Sha256)),
        ("PS384", Algorithm::Pss(Hash::Sha384)),
        ("PS512", Algorithm::Pss(Hash::Sha512)),
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, a)| *a)
    }

    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|(_, a)| *a == self).map_or("?", |(n, _)| n)
    }

    pub fn hash(self) -> Hash {
        match self {
            Algorithm::Pkcs1(h) | Algorithm::Pss(h) => h,
        }
    }
}

/// The digest wrapped with its algorithm name, as PKCS#1 v1.5 signs it.
pub fn digest_info(hash: Hash, digest: &[u8]) -> Vec<u8> {
    [hash.prefix(), digest].concat()
}

fn mgf1(hash: Hash, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 64);
    let mut n = 0u32;
    while out.len() < len {
        out.extend(hash.digest(&[seed, &n.to_be_bytes()].concat()));
        n += 1;
    }
    out.truncate(len);
    out
}

/// EMSA-PSS (RFC 8017, 9.1.1) for keys whose size is a multiple of 8 bits.
pub fn pss_encode(hash: Hash, mgf: Hash, digest: &[u8], salt: &[u8], key_bytes: usize) -> Result<Vec<u8>> {
    let h_len = hash.len();
    if digest.len() != h_len || key_bytes < h_len + salt.len() + 2 {
        return Err(Error::BadData("digest or salt length"));
    }
    let h = hash.digest(&[&[0u8; 8][..], digest, salt].concat());
    let db_len = key_bytes - h_len - 1;
    let mut db = vec![0u8; db_len - salt.len() - 1];
    db.push(0x01);
    db.extend_from_slice(salt);
    for (d, m) in db.iter_mut().zip(mgf1(mgf, &h, db_len)) {
        *d ^= m;
    }
    db[0] &= 0x7F;
    db.extend(h);
    db.push(0xBC);
    Ok(db)
}

/// Checks a padded block made by `pss_encode`.
pub fn pss_check(hash: Hash, mgf: Hash, digest: &[u8], salt: usize, block: &[u8]) -> bool {
    let h_len = hash.len();
    if digest.len() != h_len || block.len() < h_len + salt + 2 || block[block.len() - 1] != 0xBC || block[0] & 0x80 != 0 {
        return false;
    }
    let (db, rest) = block.split_at(block.len() - h_len - 1);
    let h = &rest[..h_len];
    let mut db: Vec<u8> = db.iter().zip(mgf1(mgf, h, db.len())).map(|(a, b)| a ^ b).collect();
    db[0] &= 0x7F;
    let (front, tail) = db.split_at(db.len() - salt);
    let filled = front.split_last().is_some_and(|(one, zeros)| *one == 1 && zeros.iter().all(|b| *b == 0));
    filled && hash.digest(&[&[0u8; 8][..], digest, tail].concat()) == h
}

/// PKCS#1 v1.5 filling around a block to sign.
pub fn sign_block_pad(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let gap = size.checked_sub(data.len() + 3).filter(|g| *g >= 8).ok_or(Error::BadData("data length"))?;
    Ok([&[0, 1][..], &vec![0xFF; gap], &[0], data].concat())
}

/// PKCS#1 v1.5 filling around a block to encrypt.
pub fn secret_block_pad(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let gap = size.checked_sub(data.len() + 3).filter(|g| *g >= 8).ok_or(Error::BadData("data length"))?;
    let mut fill = Vec::with_capacity(gap);
    while fill.len() < gap {
        fill.extend(random(gap)?.into_iter().filter(|b| *b != 0));
    }
    fill.truncate(gap);
    Ok([&[0, 2][..], &fill, &[0], data].concat())
}

pub fn secret_block_open(block: &[u8]) -> Result<Vec<u8>> {
    let bad = Error::BadData("filling");
    let body = block.strip_prefix(&[0, 2]).ok_or(bad.clone())?;
    match body.iter().position(|b| *b == 0) {
        Some(n) if n >= 8 => Ok(body[n + 1..].to_vec()),
        _ => Err(bad),
    }
}

/// The bare public-key sum on one full-size block.
pub fn rsa_public_raw(n: &[u8], e: &[u8], block: &[u8]) -> Result<Vec<u8>> {
    let bad = |_| Error::BadData("public key");
    if block.len() != n.len() {
        return Err(Error::BadData("block"));
    }
    let key = PublicKey::new(uint(n)?, uint(e)?).map_err(bad)?;
    let c = rsa::hazmat::rsa_encrypt(&key, &uint(block)?).map_err(bad)?.to_be_bytes();
    let mut out = vec![0u8; n.len().saturating_sub(c.len())];
    out.extend_from_slice(&c[c.len().saturating_sub(n.len())..]);
    Ok(out)
}

pub fn random(len: usize) -> Result<Vec<u8>> {
    let mut b = vec![0u8; len];
    getrandom::fill(&mut b).map_err(|e| Error::Other(format!("No random numbers: {e}")))?;
    Ok(b)
}

pub fn public_key(cert_der: &[u8]) -> Result<PublicKey> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|_| Error::BadData("certificate"))?;
    PublicKey::from_public_key_der(cert.public_key().raw)
        .map_err(|_| Error::BadData("certificate key type"))
}

/// Modulus and public exponent, big endian.
pub fn public_parts(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let k = public_key(cert_der)?;
    Ok((k.n_bytes().to_vec(), k.e_bytes().to_vec()))
}

/// Checks a signature made with the certificate's key.
pub fn verify(cert_der: &[u8], alg: Algorithm, digest: &[u8], sig: &[u8]) -> Result<bool> {
    let key = public_key(cert_der)?;
    if digest.len() != alg.hash().len() || sig.len() != key.size() {
        return Ok(false);
    }
    Ok(match alg {
        Algorithm::Pkcs1(h) => key
            .verify(rsa::Pkcs1v15Sign::new_unprefixed(), &digest_info(h, digest), sig)
            .is_ok(),
        Algorithm::Pss(Hash::Sha256) => key.verify(rsa::Pss::<sha2::Sha256>::new(), digest, sig).is_ok(),
        Algorithm::Pss(Hash::Sha384) => key.verify(rsa::Pss::<sha2::Sha384>::new(), digest, sig).is_ok(),
        Algorithm::Pss(Hash::Sha512) => key.verify(rsa::Pss::<sha2::Sha512>::new(), digest, sig).is_ok(),
        Algorithm::Pss(_) => false,
    })
}

/// Scrambles one card challenge with the admin key (3DES or AES by key size).
pub fn answer_challenge(key: &[u8], challenge: &[u8]) -> Result<Vec<u8>> {
    use cipher::{BlockCipherEncrypt, KeyInit};
    let bad = |_| Error::BadData("admin key");
    let mut block = challenge.to_vec();
    match (key.len(), block.len()) {
        (24, 8) => des::TdesEde3::new_from_slice(key)
            .map_err(bad)?
            .encrypt_block((&mut block[..]).try_into().map_err(|_| Error::BadData("challenge"))?),
        (32, 16) => aes::Aes256::new_from_slice(key)
            .map_err(bad)?
            .encrypt_block((&mut block[..]).try_into().map_err(|_| Error::BadData("challenge"))?),
        (24, 16) => aes::Aes192::new_from_slice(key)
            .map_err(bad)?
            .encrypt_block((&mut block[..]).try_into().map_err(|_| Error::BadData("challenge"))?),
        _ => return Err(Error::BadData("admin key")),
    }
    Ok(block)
}

pub fn uint(bytes: &[u8]) -> Result<BoxedUint> {
    BoxedUint::from_be_slice(bytes, bytes.len() as u32 * 8).map_err(|_| Error::BadData("number"))
}

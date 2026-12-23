//! Signing, checking signatures, encrypting and decrypting.

use crate::objects::{Home, Object};
use crate::state::{rv, Rv, State};
use bridge_core::block::{Blocks, Kind};
use bridge_core::crypto::{self, DynDigest, Hash};
use bridge_core::practice::{rsa_key, rsa_raw};
use bridge_core::SignInput;
use cryptoki_sys::*;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum How {
    /// PKCS#1 filling; the data is hashed first when a hash is named.
    Pkcs1(Option<Hash>),
    /// The program fills the whole block itself.
    Raw,
    Ecdsa(Option<Hash>),
    Pss { first: Option<Hash>, hash: Hash, mgf: Hash, salt: usize },
}

/// Digests the original offers, in its order.
pub const DIGESTS: [(CK_MECHANISM_TYPE, Hash); 7] = [
    (CKM_MD5, Hash::Md5),
    (CKM_SHA_1, Hash::Sha1),
    (CKM_SHA224, Hash::Sha224),
    (CKM_SHA256, Hash::Sha256),
    (CKM_SHA384, Hash::Sha384),
    (CKM_SHA512, Hash::Sha512),
    (CKM_RIPEMD160, Hash::Ripemd160),
];

pub const RSA: [(CK_MECHANISM_TYPE, How); 9] = [
    (CKM_RSA_PKCS, How::Pkcs1(None)),
    (CKM_RSA_X_509, How::Raw),
    (CKM_RIPEMD160_RSA_PKCS, How::Pkcs1(Some(Hash::Ripemd160))),
    (CKM_MD5_RSA_PKCS, How::Pkcs1(Some(Hash::Md5))),
    (CKM_SHA1_RSA_PKCS, How::Pkcs1(Some(Hash::Sha1))),
    (CKM_SHA224_RSA_PKCS, How::Pkcs1(Some(Hash::Sha224))),
    (CKM_SHA256_RSA_PKCS, How::Pkcs1(Some(Hash::Sha256))),
    (CKM_SHA384_RSA_PKCS, How::Pkcs1(Some(Hash::Sha384))),
    (CKM_SHA512_RSA_PKCS, How::Pkcs1(Some(Hash::Sha512))),
];

pub const EC: [(CK_MECHANISM_TYPE, How); 6] = [
    (CKM_ECDSA, How::Ecdsa(None)),
    (CKM_ECDSA_SHA1, How::Ecdsa(Some(Hash::Sha1))),
    (CKM_ECDSA_SHA224, How::Ecdsa(Some(Hash::Sha224))),
    (CKM_ECDSA_SHA256, How::Ecdsa(Some(Hash::Sha256))),
    (CKM_ECDSA_SHA384, How::Ecdsa(Some(Hash::Sha384))),
    (CKM_ECDSA_SHA512, How::Ecdsa(Some(Hash::Sha512))),
];

/// Our addition: the original doesn't list these, but current websites need them.
pub const PSS: [(CK_MECHANISM_TYPE, Option<Hash>); 5] = [
    (CKM_RSA_PKCS_PSS, None),
    (CKM_SHA1_RSA_PKCS_PSS, Some(Hash::Sha1)),
    (CKM_SHA256_RSA_PKCS_PSS, Some(Hash::Sha256)),
    (CKM_SHA384_RSA_PKCS_PSS, Some(Hash::Sha384)),
    (CKM_SHA512_RSA_PKCS_PSS, Some(Hash::Sha512)),
];

/// A mechanism with its parameter copied out of the caller's memory.
pub struct Mechanism {
    pub kind: CK_MECHANISM_TYPE,
    pub param: Vec<u8>,
}

impl Mechanism {
    fn no_param(&self) -> Rv {
        if self.param.is_empty() { Ok(()) } else { Err(CKR_MECHANISM_PARAM_INVALID) }
    }

    fn sign_how(&self) -> Rv<How> {
        if let Some((_, how)) = RSA.iter().chain(&EC).find(|(k, _)| *k == self.kind) {
            self.no_param()?;
            return Ok(*how);
        }
        let (_, first) = *PSS.iter().find(|(k, _)| *k == self.kind).ok_or(CKR_MECHANISM_INVALID)?;
        const WORD: usize = size_of::<CK_ULONG>();
        let word = |i: usize| -> Rv<CK_ULONG> {
            let b = self.param.get(i * WORD..(i + 1) * WORD).ok_or(CKR_MECHANISM_PARAM_INVALID)?;
            b.try_into().map(CK_ULONG::from_ne_bytes).map_err(|_| CKR_MECHANISM_PARAM_INVALID)
        };
        let find = |all: [(CK_ULONG, Hash); 5], want: CK_ULONG| {
            all.into_iter().find(|(k, _)| *k == want).map(|(_, h)| h).ok_or(CKR_MECHANISM_PARAM_INVALID)
        };
        let hash = find(
            [
                (CKM_SHA_1, Hash::Sha1),
                (CKM_SHA224, Hash::Sha224),
                (CKM_SHA256, Hash::Sha256),
                (CKM_SHA384, Hash::Sha384),
                (CKM_SHA512, Hash::Sha512),
            ],
            word(0)?,
        )?;
        let mgf = find(
            [
                (CKG_MGF1_SHA1, Hash::Sha1),
                (CKG_MGF1_SHA224, Hash::Sha224),
                (CKG_MGF1_SHA256, Hash::Sha256),
                (CKG_MGF1_SHA384, Hash::Sha384),
                (CKG_MGF1_SHA512, Hash::Sha512),
            ],
            word(1)?,
        )?;
        let salt = word(2)? as usize;
        if salt > 512 || first.is_some_and(|h| h != hash) {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        Ok(How::Pss { first, hash, mgf, salt })
    }
}

/// A signature being made or checked.
pub struct SignOp {
    key: Object,
    how: How,
    hasher: Option<Box<dyn DynDigest + Send>>,
    data: Vec<u8>,
    pub in_pieces: bool,
}

impl SignOp {
    pub fn new(m: &Mechanism, key: &Object, signing: bool) -> Rv<Self> {
        let how = m.sign_how()?;
        let (class, right) = if signing { (CKO_PRIVATE_KEY, CKA_SIGN) } else { (CKO_PUBLIC_KEY, CKA_VERIFY) };
        let kind = if matches!(how, How::Ecdsa(_)) { CKK_EC } else { CKK_RSA };
        if key.class() != class || key.key_type() != kind {
            return Err(CKR_KEY_TYPE_INCONSISTENT);
        }
        if !key.flag(right) {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
        }
        let first = match how {
            How::Pkcs1(h) | How::Ecdsa(h) | How::Pss { first: h, .. } => h,
            How::Raw => None,
        };
        Ok(SignOp { key: key.clone(), how, hasher: first.map(Hash::start), data: vec![], in_pieces: false })
    }

    pub fn update(&mut self, data: &[u8]) {
        match &mut self.hasher {
            Some(h) => h.update(data),
            None => self.data.extend_from_slice(data),
        }
    }

    pub fn signature_size(&self) -> usize {
        match self.key.curve() {
            Some(c) if self.how_is_ec() => c.size() * 2,
            _ => self.key.bytes(CKA_MODULUS).len(),
        }
    }

    fn how_is_ec(&self) -> bool {
        matches!(self.how, How::Ecdsa(_))
    }

    /// The data itself, or its digest.
    fn message(&mut self) -> Vec<u8> {
        match self.hasher.take() {
            Some(h) => h.finalize().to_vec(),
            None => std::mem::take(&mut self.data),
        }
    }

    /// The digest for an elliptic-curve signature.
    fn ec_digest(&mut self, size: usize) -> Rv<Vec<u8>> {
        let named = self.hasher.is_some();
        let mut d = self.message();
        if d.len() > size {
            if !named {
                return Err(CKR_DATA_LEN_RANGE);
            }
            // The standard way to use a long digest with a short curve.
            d.truncate(size);
        }
        Ok(d)
    }

    /// The bytes PKCS#1 filling goes around.
    fn pkcs1_data(&mut self, size: usize) -> Rv<Vec<u8>> {
        let How::Pkcs1(hash) = self.how else { return Err(CKR_GENERAL_ERROR) };
        let m = self.message();
        let d = hash.map_or(m.clone(), |h| crypto::digest_info(h, &m));
        if d.len() + 11 > size { Err(CKR_DATA_LEN_RANGE) } else { Ok(d) }
    }

    fn pss_digest(&mut self, hash: Hash) -> Rv<Vec<u8>> {
        let m = self.message();
        if m.len() == hash.len() { Ok(m) } else { Err(CKR_DATA_LEN_RANGE) }
    }

    pub fn sign(mut self, s: &mut State, h: CK_SESSION_HANDLE) -> Rv<Vec<u8>> {
        let slot = s.session(h)?.slot;
        let size = self.key.bytes(CKA_MODULUS).len();
        if self.how_is_ec() {
            let curve = self.key.curve().ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
            let digest = self.ec_digest(curve.size())?;
            return match self.key.home {
                Home::Key { file, .. } => s.on_card(slot, |c| c.sign_ec(file | 1, &digest, curve.size())),
                _ => curve.sign(self.key.bytes(CKA_VALUE), &digest).map_err(rv),
            };
        }
        let (block, whole) = match self.how {
            How::Pkcs1(_) => (self.pkcs1_data(size)?, false),
            How::Pss { hash, mgf, salt, .. } => {
                let digest = self.pss_digest(hash)?;
                let salt = crypto::random(salt).map_err(rv)?;
                (crypto::pss_encode(hash, mgf, &digest, &salt, size).map_err(|_| CKR_DATA_LEN_RANGE)?, true)
            }
            _ => (self.message(), true),
        };
        if whole && block.len() != size {
            return Err(CKR_DATA_LEN_RANGE);
        }
        if let Home::Key { file, .. } = self.key.home {
            let input = if whole { SignInput::Raw(&block) } else { SignInput::Pkcs1(&block) };
            return s.on_card(slot, |c| c.sign(file | 1, input));
        }
        let full = if whole { block } else { crypto::sign_block_pad(&block, size).map_err(rv)? };
        private_sum(&self.key, &full)
    }

    pub fn verify(mut self, sig: &[u8]) -> Rv {
        let good = if self.how_is_ec() {
            let curve = self.key.curve().ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
            let digest = self.ec_digest(curve.size())?;
            curve.verify(self.key.point(), &digest, sig)
        } else {
            let (n, e) = (self.key.bytes(CKA_MODULUS).to_vec(), self.key.bytes(CKA_PUBLIC_EXPONENT).to_vec());
            let opened = crypto::rsa_public_raw(&n, &e, sig).map_err(|_| CKR_SIGNATURE_INVALID)?;
            match self.how {
                How::Pss { hash, mgf, salt, .. } => {
                    let digest = self.pss_digest(hash)?;
                    crypto::pss_check(hash, mgf, &digest, salt, &opened)
                }
                How::Pkcs1(_) => {
                    let d = self.pkcs1_data(n.len())?;
                    crypto::sign_block_pad(&d, n.len()).map_err(rv)? == opened
                }
                _ => {
                    let m = self.message();
                    if m.len() != n.len() {
                        return Err(CKR_DATA_LEN_RANGE);
                    }
                    m == opened
                }
            }
        };
        if good { Ok(()) } else { Err(CKR_SIGNATURE_INVALID) }
    }
}

/// The private-key sum with a key that only lives in memory.
fn private_sum(key: &Object, block: &[u8]) -> Rv<Vec<u8>> {
    let primes = [key.bytes(CKA_PRIME_1), key.bytes(CKA_PRIME_2)];
    let k = rsa_key(key.bytes(CKA_MODULUS), key.bytes(CKA_PUBLIC_EXPONENT), key.bytes(CKA_PRIVATE_EXPONENT), &primes);
    rsa_raw(&k.map_err(rv)?, block).map_err(rv)
}

enum Tool {
    Blocks(Option<Blocks>),
    Rsa { raw: bool, data: Zeroizing<Vec<u8>> },
}

/// Encryption or decryption under way.
pub struct CipherOp {
    key: Object,
    tool: Tool,
    encrypting: bool,
    pub in_pieces: bool,
    /// A finished answer the caller had too little room for.
    answer: Option<Zeroizing<Vec<u8>>>,
}

impl CipherOp {
    pub fn new(m: &Mechanism, key: &Object, encrypting: bool) -> Rv<Self> {
        let right = if encrypting { CKA_ENCRYPT } else { CKA_DECRYPT };
        let class = key.class();
        let tool = match m.kind {
            CKM_RSA_PKCS | CKM_RSA_X_509 => {
                m.no_param()?;
                let want = if encrypting { CKO_PUBLIC_KEY } else { CKO_PRIVATE_KEY };
                if class != want || key.key_type() != CKK_RSA {
                    return Err(CKR_KEY_TYPE_INCONSISTENT);
                }
                Tool::Rsa { raw: m.kind == CKM_RSA_X_509, data: Zeroizing::default() }
            }
            _ => {
                let (kind, chained, pad) = match m.kind {
                    CKM_AES_ECB => (Kind::Aes, false, false),
                    CKM_AES_CBC => (Kind::Aes, true, false),
                    CKM_AES_CBC_PAD => (Kind::Aes, true, true),
                    CKM_DES_ECB => (Kind::Des, false, false),
                    CKM_DES_CBC => (Kind::Des, true, false),
                    CKM_DES3_ECB => (Kind::TripleDes, false, false),
                    CKM_DES3_CBC => (Kind::TripleDes, true, false),
                    _ => return Err(CKR_MECHANISM_INVALID),
                };
                let fits = match kind {
                    Kind::Aes => key.key_type() == CKK_AES,
                    Kind::Des => key.key_type() == CKK_DES,
                    Kind::TripleDes => matches!(key.key_type(), CKK_DES2 | CKK_DES3),
                };
                if class != CKO_SECRET_KEY || !fits {
                    return Err(CKR_KEY_TYPE_INCONSISTENT);
                }
                let size = if kind == Kind::Aes { 16 } else { 8 };
                if m.param.len() != if chained { size } else { 0 } {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
                let iv = chained.then_some(m.param.as_slice());
                let b = Blocks::new(kind, key.bytes(CKA_VALUE), iv, pad, encrypting).map_err(|_| CKR_KEY_SIZE_RANGE)?;
                Tool::Blocks(Some(b))
            }
        };
        if !key.flag(right) {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
        }
        Ok(CipherOp { key: key.clone(), tool, encrypting, in_pieces: false, answer: None })
    }

    /// The most room an answer to `len` bytes can need.
    pub fn room(&self, len: usize) -> usize {
        match &self.tool {
            Tool::Rsa { .. } => self.key.bytes(CKA_MODULUS).len(),
            Tool::Blocks(None) => 0,
            Tool::Blocks(Some(b)) if self.encrypting => (len / b.size() + 1) * b.size(),
            Tool::Blocks(Some(b)) => len - len % b.size(),
        }
    }

    /// Room needed by the next `update`, exactly.
    pub fn update_room(&self, len: usize) -> usize {
        match &self.tool {
            Tool::Blocks(Some(b)) => b.ready(len),
            _ => 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        match &mut self.tool {
            Tool::Blocks(Some(b)) => b.update(data),
            Tool::Blocks(None) => vec![],
            Tool::Rsa { data: all, .. } => {
                all.extend_from_slice(data);
                vec![]
            }
        }
    }

    /// The end of the answer. Kept until taken, so a retry with more room works.
    pub fn finish(&mut self, s: &mut State, h: CK_SESSION_HANDLE, rest: &[u8]) -> Rv<&Zeroizing<Vec<u8>>> {
        if self.answer.is_none() {
            let mut out = self.update(rest);
            out.extend(self.end(s, h)?);
            self.answer = Some(Zeroizing::new(out));
        }
        self.answer.as_ref().ok_or(CKR_GENERAL_ERROR)
    }

    fn end(&mut self, s: &mut State, h: CK_SESSION_HANDLE) -> Rv<Vec<u8>> {
        let wrong_length = if self.encrypting { CKR_DATA_LEN_RANGE } else { CKR_ENCRYPTED_DATA_LEN_RANGE };
        let (raw, data) = match &mut self.tool {
            Tool::Blocks(b) => {
                let b = b.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
                return b.finish().map_err(|_| wrong_length);
            }
            Tool::Rsa { raw, data } => (*raw, data),
        };
        let size = self.key.bytes(CKA_MODULUS).len();
        if self.encrypting {
            let block = if raw { data.to_vec() } else { crypto::secret_block_pad(data, size).map_err(|_| wrong_length)? };
            if block.len() != size {
                return Err(wrong_length);
            }
            return crypto::rsa_public_raw(self.key.bytes(CKA_MODULUS), self.key.bytes(CKA_PUBLIC_EXPONENT), &block).map_err(rv);
        }
        if data.len() != size {
            return Err(wrong_length);
        }
        let opened = Zeroizing::new(match self.key.home {
            Home::Key { file, .. } => {
                let slot = s.session(h)?.slot;
                s.on_card(slot, |c| c.decrypt(file | 1, data))?
            }
            _ => private_sum(&self.key, data)?,
        });
        if raw {
            return Ok(opened.to_vec());
        }
        crypto::secret_block_open(&opened).map_err(|_| CKR_ENCRYPTED_DATA_INVALID)
    }
}

//! Scrambling data on the computer with temporary keys: AES, DES and triple DES.

use crate::error::{Error, Result};
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Aes,
    Des,
    TripleDes,
}

type OneBlock = Box<dyn Fn(&mut [u8]) + Send>;

/// Works through data that may arrive in pieces.
pub struct Blocks {
    run: OneBlock,
    encrypting: bool,
    /// Previous block when blocks are chained.
    chain: Option<Vec<u8>>,
    pad: bool,
    size: usize,
    held: Vec<u8>,
}

fn one<C>(key: &[u8], encrypting: bool) -> Result<OneBlock>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit + Send + 'static,
{
    let c = C::new_from_slice(key).map_err(|_| Error::BadData("key length"))?;
    Ok(Box::new(move |b| {
        // `Blocks` only ever hands over whole blocks.
        if let Ok(b) = b.try_into() {
            if encrypting { c.encrypt_block(b) } else { c.decrypt_block(b) }
        }
    }))
}

impl Blocks {
    pub fn new(kind: Kind, key: &[u8], iv: Option<&[u8]>, pad: bool, encrypting: bool) -> Result<Self> {
        let size = if kind == Kind::Aes { 16 } else { 8 };
        if iv.is_some_and(|v| v.len() != size) {
            return Err(Error::BadData("starting block"));
        }
        let run = match (kind, key.len()) {
            (Kind::Aes, 16) => one::<aes::Aes128>(key, encrypting)?,
            (Kind::Aes, 24) => one::<aes::Aes192>(key, encrypting)?,
            (Kind::Aes, _) => one::<aes::Aes256>(key, encrypting)?,
            (Kind::Des, _) => one::<des::Des>(key, encrypting)?,
            (Kind::TripleDes, 16) => one::<des::TdesEde2>(key, encrypting)?,
            (Kind::TripleDes, _) => one::<des::TdesEde3>(key, encrypting)?,
        };
        Ok(Blocks { run, encrypting, chain: iv.map(<[u8]>::to_vec), pad, size, held: vec![] })
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// How many bytes `update` will return for `len` more bytes.
    pub fn ready(&self, len: usize) -> usize {
        let have = self.held.len() + len;
        // The last block must wait: it may turn out to hold the filling.
        let keep = if self.pad && !self.encrypting { have.min(1) } else { 0 };
        (have - keep) / self.size * self.size
    }

    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        let n = self.ready(data.len());
        self.held.extend_from_slice(data);
        let rest = self.held.split_off(n);
        let mut out = std::mem::replace(&mut self.held, rest);
        for b in out.chunks_exact_mut(self.size) {
            match (&mut self.chain, self.encrypting) {
                (None, _) => (self.run)(b),
                (Some(prev), true) => {
                    b.iter_mut().zip(prev.iter()).for_each(|(x, p)| *x ^= p);
                    (self.run)(b);
                    prev.copy_from_slice(b);
                }
                (Some(prev), false) => {
                    let sealed = b.to_vec();
                    (self.run)(b);
                    b.iter_mut().zip(prev.iter()).for_each(|(x, p)| *x ^= p);
                    *prev = sealed;
                }
            }
        }
        out
    }

    pub fn finish(mut self) -> Result<Vec<u8>> {
        let bad = Error::BadData("data length");
        if !self.pad {
            return if self.held.is_empty() { Ok(vec![]) } else { Err(bad) };
        }
        if self.encrypting {
            let n = self.size - self.held.len();
            return Ok(self.update(&vec![n as u8; n]));
        }
        if self.held.len() != self.size {
            return Err(bad);
        }
        self.pad = false;
        let mut last = self.update(&[]);
        let n = last.last().copied().unwrap_or(0) as usize;
        if n == 0 || n > self.size || last[self.size - n..].iter().any(|b| *b as usize != n) {
            return Err(Error::BadData("filling"));
        }
        last.truncate(self.size - n);
        Ok(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(mut b: Blocks, data: &[u8], step: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for part in data.chunks(step) {
            let n = b.ready(part.len());
            let got = b.update(part);
            assert_eq!(got.len(), n);
            out.extend(got);
        }
        out.extend(b.finish().unwrap());
        out
    }

    #[test]
    fn known_answers() {
        // FIPS 197 appendix C.1 and the classic DES example.
        let key: Vec<u8> = (0..16).collect();
        let plain: Vec<u8> = (0..16).map(|i| i * 0x11).collect();
        let got = all(Blocks::new(Kind::Aes, &key, None, false, true).unwrap(), &plain, 16);
        assert_eq!(got[..4], [0x69, 0xC4, 0xE0, 0xD8]);
        let key = 0x133457799BBCDFF1u64.to_be_bytes();
        let got = all(Blocks::new(Kind::Des, &key, None, false, true).unwrap(), &0x0123456789ABCDEFu64.to_be_bytes(), 8);
        assert_eq!(got, 0x85E813540F0AB405u64.to_be_bytes());
    }

    #[test]
    fn pieces_and_filling() {
        let data: Vec<u8> = (0..100).collect();
        for (kind, len) in [(Kind::Aes, 32), (Kind::Aes, 24), (Kind::Des, 8), (Kind::TripleDes, 16), (Kind::TripleDes, 24)] {
            let key: Vec<u8> = (1..=len).collect();
            let iv = vec![9; if kind == Kind::Aes { 16 } else { 8 }];
            let sealed = all(Blocks::new(kind, &key, Some(&iv), true, true).unwrap(), &data, 7);
            assert_eq!(sealed.len(), 100usize.div_ceil(iv.len()) * iv.len() + if 100 % iv.len() == 0 { iv.len() } else { 0 });
            assert_eq!(all(Blocks::new(kind, &key, Some(&iv), true, false).unwrap(), &sealed, 5), data);
        }
        let mut b = Blocks::new(Kind::Aes, &[0; 16], None, false, true).unwrap();
        b.update(&[1; 5]);
        assert!(b.finish().is_err());
        assert!(Blocks::new(Kind::Aes, &[0; 5], None, false, true).is_err());
    }
}

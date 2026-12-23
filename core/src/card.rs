//! Driver for ID cards whose chip runs the "CardEdge" key applet (Serbian ID,
//! health insurance and chamber of commerce cards).
//!
//! This file reads certificates, checks PINs and signs. `token.rs` holds the rest:
//! writing files, making keys, the admin key. The commands match what the original
//! middleware sends; the code is our own. It has only been exercised against
//! `practice::VirtualCard`, never a real card.

use crate::error::{Error, Result};
use std::io::Read;

/// Sends one command to a card and returns the reply, status word included.
pub trait Transport {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>>;
    /// The older T=0 protocol wants no trailing length byte after command data.
    fn is_t0(&self) -> bool {
        false
    }
}

const APPLET: [u8; 12] = [
    0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35,
];
pub(crate) const ROOT_DIR: u16 = 0x7000;
const PIN_REF: u8 = 0x80;
pub const PIN_LEN: usize = 8;

pub(crate) const OK: u16 = 0x9000;

pub const CMAP_RECORD: usize = 86;
pub const CMAP_FLAGS: usize = 80;
pub const CMAP_SIG_BITS: usize = 82;
pub const CMAP_KX_BITS: usize = 84;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySlot {
    /// Key-exchange container: signing in to websites.
    Exchange = 1,
    /// Signature container: signing documents.
    Signature = 2,
}

pub fn key_fid(container: u16, slot: KeySlot) -> u16 {
    0x6000 | ((container << 4) & 0x0FF0) | ((slot as u16) << 2) | 1
}

/// What the card is asked to sign.
pub enum SignInput<'a> {
    /// A DigestInfo (or other short block); the card adds PKCS#1 v1.5 padding.
    Pkcs1(&'a [u8]),
    /// A block already padded to the size of the key.
    Raw(&'a [u8]),
}

/// A certificate file found on the card.
#[derive(Debug, Clone)]
pub struct CardCert {
    pub slot: KeySlot,
    pub der: Vec<u8>,
    /// None when the card lists no private key for it.
    pub key_fid: Option<u16>,
    pub key_bits: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DirEntry {
    pub name: String,
    pub fid: u16,
    pub is_dir: bool,
}

pub struct CardEdge<'a> {
    link: &'a mut dyn Transport,
    pub(crate) pin_used: bool,
}

impl<'a> CardEdge<'a> {
    /// Selects the key applet; fails with `UnsupportedCard` if it isn't there.
    pub fn open(link: &'a mut dyn Transport) -> Result<Self> {
        let mut card = CardEdge { link, pin_used: false };
        let (_, sw) = card.command(0xA4, 0x04, 0x00, &APPLET, None)?;
        if sw != OK {
            return Err(Error::UnsupportedCard);
        }
        Ok(card)
    }

    /// True once a PIN was sent, so the caller knows to reset the card after.
    pub fn pin_was_used(&self) -> bool {
        self.pin_used
    }

    pub(crate) fn command(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<u8>) -> Result<(Vec<u8>, u16)> {
        let mut apdu = vec![0x00, ins, p1, p2];
        if !data.is_empty() {
            if data.len() > 255 {
                return Err(Error::BadData("command too long"));
            }
            apdu.push(data.len() as u8);
            apdu.extend_from_slice(data);
        }
        if let Some(le) = le {
            if data.is_empty() || !self.link.is_t0() {
                apdu.push(le);
            }
        }
        let result = self.exchange(&mut apdu, data.is_empty() && le.is_some());
        zeroize::Zeroize::zeroize(&mut apdu);
        result
    }

    /// Extended form, for data and replies longer than a short command can carry.
    pub(crate) fn command_long(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<(Vec<u8>, u16)> {
        let mut apdu = vec![0x00, ins, p1, p2, 0];
        apdu.extend((data.len() as u16).to_be_bytes());
        apdu.extend_from_slice(data);
        apdu.extend([0, 0]);
        self.exchange(&mut apdu, false)
    }

    /// Commands the applet keeps in its own class (0xB0).
    pub(crate) fn own_command(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<u8>) -> Result<(Vec<u8>, u16)> {
        let mut apdu = vec![0xB0, ins, p1, p2];
        if !data.is_empty() {
            apdu.push(data.len() as u8);
            apdu.extend_from_slice(data);
        }
        if let Some(le) = le {
            if data.is_empty() || !self.link.is_t0() {
                apdu.push(le);
            }
        }
        self.exchange(&mut apdu, data.is_empty() && le.is_some())
    }

    fn exchange(&mut self, apdu: &mut [u8], can_fix_length: bool) -> Result<(Vec<u8>, u16)> {
        let mut out = Vec::new();
        let (mut body, mut sw) = split(self.link.transmit(apdu)?)?;
        // 6Cxx: "ask again with this length".
        if sw >> 8 == 0x6C && can_fix_length {
            if let Some(last) = apdu.last_mut() {
                *last = sw as u8;
            }
            (body, sw) = split(self.link.transmit(apdu)?)?;
        }
        out.extend(body);
        // 61xx: "there is more, come and get it".
        while sw >> 8 == 0x61 {
            let (more, next) = split(self.link.transmit(&[0x00, 0xC0, 0x00, 0x00, sw as u8])?)?;
            if more.is_empty() && next >> 8 == 0x61 {
                return Err(Error::BadData("endless reply"));
            }
            out.extend(more);
            sw = next;
        }
        Ok((out, sw))
    }

    pub(crate) fn read_file(&mut self, fid: u16) -> Result<Vec<u8>> {
        let (head, sw) = self.command(0xA4, 0x00, 0x00, &fid.to_be_bytes(), Some(10))?;
        if sw != OK {
            return Err(Error::Refused(sw));
        }
        if head.len() < 4 {
            return Err(Error::BadData("file header"));
        }
        let size = u16::from_be_bytes([head[2], head[3]]) as usize;
        if size > 0x7FFF {
            return Err(Error::BadData("file size"));
        }
        let mut data = Vec::with_capacity(size);
        while data.len() < size {
            let at = data.len();
            let want = (size - at).min(0xF0);
            let (part, sw) = self.command(0xB0, (at >> 8) as u8, at as u8, &[], Some(want as u8))?;
            if sw != OK {
                return Err(Error::Refused(sw));
            }
            if part.is_empty() {
                break;
            }
            data.extend(part);
        }
        data.truncate(size);
        Ok(data)
    }

    pub(crate) fn read_dir(&mut self, fid: u16) -> Result<Vec<DirEntry>> {
        parse_dir(&self.read_file(fid)?)
    }

    /// Every certificate on the card with the key that belongs to it.
    pub fn certificates(&mut self) -> Result<Vec<CardCert>> {
        let root = self.read_dir(ROOT_DIR)?;
        let folder = root
            .iter()
            .find(|e| e.is_dir && e.name == "mscp")
            .ok_or(Error::BadData("no key folder"))?
            .fid;
        let files = self.read_dir(folder)?;
        let cmap = match files.iter().find(|e| !e.is_dir && e.name == "cmapfile") {
            Some(e) => self.read_file(e.fid)?,
            None => Vec::new(),
        };
        let mut found = Vec::new();
        for f in files.iter().filter(|e| !e.is_dir) {
            let slot = match f.name.get(..3) {
                Some("kxc") => KeySlot::Exchange,
                Some("ksc") => KeySlot::Signature,
                _ => continue,
            };
            let digits = &f.name[3..];
            if digits.len() != 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let container: u16 = digits.parse().map_err(|_| Error::BadData("container"))?;
            let bits = container_bits(&cmap, container as usize, slot);
            // One damaged certificate shouldn't hide the others.
            let der = match self.read_file(f.fid).and_then(|raw| unpack_cert(&raw)) {
                Ok(d) => d,
                Err(Error::BadData(_)) => continue,
                Err(e) => return Err(e),
            };
            found.push(CardCert {
                slot,
                der,
                key_fid: (bits != 0).then(|| key_fid(container, slot)),
                key_bits: bits,
            });
        }
        Ok(found)
    }

    /// Asks how many PIN tries are left without using one up.
    pub fn pin_tries_left(&mut self) -> Result<Option<u8>> {
        let (_, sw) = self.command(0x20, 0x00, PIN_REF, &[], None)?;
        Ok(match sw {
            0x6983 => Some(0),
            sw if sw & 0xFFF0 == 0x63C0 => Some((sw & 0x0F) as u8),
            _ => None,
        })
    }

    pub fn verify_pin(&mut self, pin: &str) -> Result<()> {
        let mut block = pin_block(pin)?;
        self.pin_used = true;
        let r = self.command(0x20, 0x00, PIN_REF, &block, None);
        zeroize::Zeroize::zeroize(&mut block);
        locked_when_spent(pin_result(r?.1))
    }

    pub fn change_pin(&mut self, old: &str, new: &str) -> Result<()> {
        let mut both = [0u8; PIN_LEN * 2];
        both[..PIN_LEN].copy_from_slice(&pin_block(old)?);
        both[PIN_LEN..].copy_from_slice(&pin_block(new)?);
        self.pin_used = true;
        let r = self.command(0x24, 0x00, PIN_REF, &both, None);
        zeroize::Zeroize::zeroize(&mut both);
        locked_when_spent(pin_result(r?.1))
    }

    /// Signs with a key on the card. The PIN must have been verified first.
    pub fn sign(&mut self, key: u16, input: SignInput) -> Result<Vec<u8>> {
        let (algorithm, block) = match input {
            SignInput::Pkcs1(b) => (0x02, b),
            SignInput::Raw(b) => (0x00, b),
        };
        if block.is_empty() || block.len() > 512 {
            return Err(Error::BadData("block to sign"));
        }
        let [hi, lo] = key.to_be_bytes();
        let env = [0x80, 0x01, algorithm, 0x84, 0x02, hi, lo];
        let (_, sw) = self.command(0x22, 0x41, 0xB6, &env, None)?;
        if sw != OK {
            return Err(Error::Refused(sw));
        }
        if block.len() > 256 {
            // Bigger keys need commands longer than 255 bytes.
            let (sig, sw) = self.command_long(0x2A, 0x9E, 0x00, block)?;
            return if sw == OK && !sig.is_empty() { Ok(sig) } else { Err(Error::Refused(sw)) };
        }
        // A full 256-byte block is one byte too long: its first byte rides in P2.
        let (p2, rest) = if block.len() == 256 { (block[0], &block[1..]) } else { (0, block) };
        let (mut sig, sw) = self.command(0x2A, 0x9E, p2, rest, Some(0))?;
        if block.len() == 256 && sig.len() == 254 {
            // Some of these cards send the last two bytes where the status belongs.
            sig.extend(sw.to_be_bytes());
            return Ok(sig);
        }
        match sw {
            OK if !sig.is_empty() => Ok(sig),
            OK => Err(Error::BadData("empty signature")),
            sw => Err(Error::Refused(sw)),
        }
    }
}

fn split(mut reply: Vec<u8>) -> Result<(Vec<u8>, u16)> {
    if reply.len() < 2 {
        return Err(Error::BadData("short reply"));
    }
    let tail = reply.split_off(reply.len() - 2);
    Ok((reply, u16::from_be_bytes([tail[0], tail[1]])))
}

pub fn pin_is_valid(pin: &str) -> bool {
    (4..=PIN_LEN).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit())
}

fn pin_block(pin: &str) -> Result<[u8; PIN_LEN]> {
    if !pin_is_valid(pin) {
        return Err(Error::PinFormat);
    }
    let mut block = [0u8; PIN_LEN];
    block[..pin.len()].copy_from_slice(pin.as_bytes());
    Ok(block)
}

pub(crate) fn pin_result(sw: u16) -> Result<()> {
    match sw {
        OK => Ok(()),
        0x6983 => Err(Error::PinBlocked),
        sw if sw & 0xFFF0 == 0x63C0 => Err(Error::WrongPin(Some((sw & 0x0F) as u8))),
        0x6300 => Err(Error::WrongPin(None)),
        sw => Err(Error::Refused(sw)),
    }
}

/// The last wrong try locks the PIN, so people are told that right away.
fn locked_when_spent(r: Result<()>) -> Result<()> {
    match r {
        Err(Error::WrongPin(Some(0))) => Err(Error::PinBlocked),
        r => r,
    }
}

pub(crate) fn parse_dir(data: &[u8]) -> Result<Vec<DirEntry>> {
    const HEAD: usize = 10;
    const ENTRY: usize = 12;
    if data.len() < HEAD {
        return Err(Error::BadData("folder"));
    }
    let count = u16::from_le_bytes([data[6], data[7]]) as usize;
    if count > (data.len() - HEAD) / ENTRY {
        return Err(Error::BadData("folder length"));
    }
    Ok(data[HEAD..]
        .chunks_exact(ENTRY)
        .take(count)
        .map(|e| DirEntry {
            name: String::from_utf8_lossy(&e[..8])
                .trim_end_matches(['\0', ' '])
                .to_string(),
            fid: u16::from_le_bytes([e[8], e[9]]),
            is_dir: e[10] != 0,
        })
        .collect())
}

/// Key size of a container, or 0 if it holds no key of that kind.
fn container_bits(cmap: &[u8], container: usize, slot: KeySlot) -> u16 {
    // The file starts with the length in use; it may have spare room after that.
    let map = match cmap {
        [lo, hi, rest @ ..] => match u16::from_le_bytes([*lo, *hi]) as usize {
            n if n % CMAP_RECORD == 0 && n <= rest.len() => &rest[..n],
            _ => cmap,
        },
        _ => cmap,
    };
    let Some(rec) = map.chunks_exact(CMAP_RECORD).nth(container) else {
        return 0;
    };
    if rec[CMAP_FLAGS] & 1 == 0 {
        return 0;
    }
    let at = match slot {
        KeySlot::Exchange => CMAP_KX_BITS,
        KeySlot::Signature => CMAP_SIG_BITS,
    };
    u16::from_le_bytes([rec[at], rec[at + 1]])
}

pub(crate) fn unpack_cert(raw: &[u8]) -> Result<Vec<u8>> {
    let body = raw.get(2..).ok_or(Error::BadData("certificate"))?;
    let der = match body {
        [0x01, 0x00, lo, hi, packed @ ..] => {
            let size = u16::from_le_bytes([*lo, *hi]) as u64;
            let mut out = Vec::new();
            flate2::read::ZlibDecoder::new(packed)
                .take(size)
                .read_to_end(&mut out)
                .map_err(|_| Error::BadData("compressed certificate"))?;
            out
        }
        [0x30, ..] => body.to_vec(),
        _ => return Err(Error::BadData("certificate format")),
    };
    trim_der(der)
}

/// Cuts anything after the outer ASN.1 element.
fn trim_der(mut der: Vec<u8>) -> Result<Vec<u8>> {
    let bad = Error::BadData("certificate length");
    let first = *der.get(1).ok_or(bad.clone())? as usize;
    let total = if first < 0x80 {
        2 + first
    } else {
        let n = first & 0x7F;
        if n == 0 || n > 3 || der.len() < 2 + n {
            return Err(bad);
        }
        2 + n + der[2..2 + n].iter().fold(0, |a, b| a << 8 | *b as usize)
    };
    if der.len() < total {
        return Err(bad);
    }
    der.truncate(total);
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_damaged_card_data() {
        assert!(parse_dir(&[0; 9]).is_err());
        assert!(parse_dir(&[0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 2]).is_err());
        assert!(unpack_cert(&[]).is_err());
        assert!(unpack_cert(&[0, 0, 0x30, 0x82, 0xFF, 0xFF]).is_err());
        assert!(unpack_cert(&[0, 0, 1, 0, 9, 9, 1, 2, 3]).is_err());
        assert_eq!(container_bits(&[], 0, KeySlot::Exchange), 0);
    }

    #[test]
    fn pin_rules() {
        assert!(pin_is_valid("1234") && pin_is_valid("12345678"));
        assert!(!pin_is_valid("123") && !pin_is_valid("123456789") && !pin_is_valid("12a4"));
        assert_eq!(pin_result(0x63C2), Err(Error::WrongPin(Some(2))));
        assert_eq!(pin_result(0x6983), Err(Error::PinBlocked));
    }
}

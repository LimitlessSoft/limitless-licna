//! What the original middleware does with a card beyond reading certificates and
//! signing: files, the object index, new and imported keys, the admin key, and
//! preparing a card. Layouts were read from the original's code; the ones marked
//! "estimate" could not be read with certainty.

use crate::card::*;
use crate::crypto::{self, answer_challenge};
use crate::ec::{self, Curve};
use crate::error::{Error, Result};
use std::io::Write;

/// Who may read, change and use a file. Bit 0 is the user PIN, bit 1 the admin key.
pub type Access = [u16; 3];
pub const EVERYONE: u16 = 0xFFFF;
pub const READ_ALL_USER_WRITE: Access = [EVERYONE, 3, 0];

const FRESHNESS: u16 = 0x70F1;
const PIN_SETUP: u16 = 0x70F2;
const CARD_INFO: u16 = 0x70F3;
const INDEX: u16 = 0x8FFF;
pub const KEY_FOLDER: &str = "mscp";
pub const DATA_FOLDER: &str = "p11data";
const CMAP: &str = "cmapfile";
const CHUNK: usize = 0x80;

/// One line of the card's own list of objects.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Record {
    pub kind: u8,
    pub object: u16,
    pub label: Vec<u8>,
    pub id: Vec<u8>,
    pub subject: Vec<u8>,
    /// The key was made on the card.
    pub local: bool,
}

pub const KIND_CERT: u8 = 1;
pub const KIND_PUBLIC: u8 = 2;
pub const KIND_PRIVATE: u8 = 3;

impl Record {
    fn parse(d: &[u8]) -> Result<Self> {
        let bad = Error::BadData("object record");
        let [kind, hi, lo, rest @ ..] = d else { return Err(bad) };
        let mut rest = rest;
        let mut part = || -> Result<Vec<u8>> {
            let (len, tail) = rest.split_first().ok_or(bad.clone())?;
            let v = tail.get(..*len as usize).ok_or(bad.clone())?.to_vec();
            rest = &tail[v.len()..];
            Ok(v)
        };
        let (label, id, subject) = (part()?, part()?, part()?);
        Ok(Record {
            kind: *kind,
            object: u16::from_be_bytes([*hi, *lo]),
            label,
            id,
            subject,
            local: rest.first().is_some_and(|b| *b != 0),
        })
    }

    fn bytes(&self) -> Vec<u8> {
        let mut d = vec![self.kind];
        d.extend(self.object.to_be_bytes());
        for p in [&self.label, &self.id, &self.subject] {
            // Each part has a one-byte length; what doesn't fit is left out whole.
            let p: &[u8] = if p.len() > 255 { &[] } else { p };
            d.push(p.len() as u8);
            d.extend_from_slice(p);
        }
        d.push(self.local as u8);
        d
    }
}

/// What the card says about itself (its answer to "capabilities").
#[derive(Debug, Clone, Default)]
pub struct Abilities {
    pub free: u16,
    pub max_pin: u8,
    pub user_pin_set: bool,
    /// One bit for each PIN the card has, the user's first.
    pub pins: u8,
    /// One bit for each PIN that is logged in now.
    pub logged_in: u8,
    /// Sizes, smallest first.
    pub rsa: Vec<u16>,
    pub rsa_make: Vec<u16>,
    pub ec: Vec<u16>,
    pub ec_make: Vec<u16>,
    pub agreement: bool,
    /// Per size: the card wants imported keys in five parts instead of one.
    pub split_import: [bool; 4],
    pub aes_admin: bool,
}

const RSA_SIZES: [u16; 4] = [1024, 2048, 3072, 4096];
const EC_SIZES: [u16; 7] = [192, 224, 256, 320, 384, 512, 521];

impl Abilities {
    fn parse(d: &[u8]) -> Result<Self> {
        let bad = Error::BadData("card abilities");
        let at = |i: usize| d.get(i).copied().ok_or(bad.clone());
        let word = |i: usize| -> Result<u16> { Ok(u16::from_be_bytes([at(i)?, at(i + 1)?])) };
        let version = word(0)?;
        // Free space, PIN length, PIN bitmap, 8 tries, PIN bitmap, 8 tries, login bitmap.
        let (free, max_pin) = (word(8)?, at(10)?);
        let pins = at(11)? | at(20)?;
        let user_pin_set = pins & 1 != 0;
        let logged_in = at(30)? & 0x7F;
        let mut p = 31;
        let pick = |sizes: &[u16], has: &dyn Fn(usize) -> bool| -> Vec<u16> {
            sizes.iter().enumerate().filter(|(i, _)| has(*i)).map(|(_, s)| *s).collect()
        };
        let everything = matches!(version, 0x108 | 0x10E);
        let mut a = Abilities { free, max_pin, user_pin_set, pins, logged_in, ..Default::default() };
        let (flags, make);
        if version == 0x110 {
            flags = u32::from_le_bytes([at(p)?, at(p + 1)?, at(p + 2)?, at(p + 3)?]);
            // One byte, one word and two more bytes sit before the key-making flags.
            p += 4 + 1 + 2 + 1 + 1;
            let ec_make = at(p)?;
            make = at(p + 1)?;
            let sign_bits = [24, 22, 12, 20, 14, 16, 18];
            let make_bits = [6, 5, 0, 4, 1, 2, 3];
            a.ec = pick(&EC_SIZES, &|i| flags >> sign_bits[i] & 1 != 0);
            a.ec_make = pick(&EC_SIZES, &|i| ec_make >> make_bits[i] & 1 != 0);
            a.agreement = true;
            a.aes_admin = true;
        } else {
            let wide = version > 0x200;
            let take = |p: &mut usize| -> Result<u16> {
                let v = if wide { word(*p)? } else { at(*p)? as u16 };
                *p += if wide { 2 } else { 1 };
                Ok(v)
            };
            flags = take(&mut p)? as u32;
            if wide {
                take(&mut p)?;
            }
            let long = wide || (2..0x202).contains(&version);
            if long {
                take(&mut p)?;
            }
            take(&mut p)?;
            if wide {
                p += 1;
            }
            make = if long {
                p += 1;
                take(&mut p)? as u8
            } else {
                0
            };
        }
        let rsa_bits = [2, 5, 8, 11];
        a.rsa = pick(&RSA_SIZES, &|i| everything || flags >> rsa_bits[i] & 1 != 0);
        a.rsa_make = pick(&RSA_SIZES, &|i| everything || make >> (i * 2) & 3 != 0);
        a.split_import = std::array::from_fn(|i| everything || make >> (i * 2 + 1) & 1 != 0);
        if everything {
            a.rsa = vec![1024, 2048];
            a.rsa_make = vec![1024, 2048];
        }
        Ok(a)
    }

    /// Reports the practice card gives (layout version 0x110).
    pub(crate) fn practice_report(free: u16, user_pin_set: bool, tries: u8, admin_tries: u8, logged_in: u8) -> Vec<u8> {
        let mut d = vec![0x01, 0x10, 0, 0, 0, 0, 0, 0];
        d.extend(free.to_be_bytes());
        d.extend([PIN_LEN as u8, user_pin_set as u8 | 2]);
        let row = [tries, admin_tries, 0, 0, 0, 0, 0, 0];
        d.extend(row);
        d.push(user_pin_set as u8 | 2);
        d.extend(row);
        d.extend([0, logged_in]);
        // Uses RSA 2048, P-256, P-384 and P-521 keys.
        d.extend((1u32 << 5 | 1 << 12 | 1 << 14 | 1 << 18).to_le_bytes());
        d.extend([0, 0, 0, 0, 0]);
        // Makes the same kinds; imported RSA keys come in one part.
        d.extend([1 | 1 << 1 | 1 << 3, 1 << 2]);
        d
    }
}

/// The user-visible name and number of a card.
#[derive(Debug, Clone, Default)]
pub struct CardName {
    pub label: Vec<u8>,
    pub serial: Vec<u8>,
}

/// An RSA key brought from outside. Numbers are big endian.
pub struct RsaParts {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
    pub d: Vec<u8>,
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub dp: Vec<u8>,
    pub dq: Vec<u8>,
    pub qinv: Vec<u8>,
}

pub enum PublicKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ec { curve: Curve, point: Vec<u8> },
}

/// A folder's own data, enough to add and remove entries.
struct Folder {
    fid: u16,
    files_left: u8,
    dirs_left: u8,
    next_file: u16,
    next_dir: u16,
    access: u16,
    entries: Vec<DirEntry>,
}

impl Folder {
    fn parse(fid: u16, d: &[u8]) -> Result<Self> {
        let entries = parse_dir(d)?;
        Ok(Folder {
            fid,
            files_left: d[0],
            dirs_left: d[1],
            next_file: u16::from_le_bytes([d[2], d[3]]),
            next_dir: u16::from_le_bytes([d[4], d[5]]),
            access: u16::from_le_bytes([d[8], d[9]]),
            entries,
        })
    }

    fn empty(fid: u16) -> Self {
        Folder {
            fid,
            files_left: if fid == ROOT_DIR { 0xF0 } else { 0xFF },
            dirs_left: if fid == ROOT_DIR { 0x0F } else { 0 },
            next_file: fid + 1,
            next_dir: if fid == ROOT_DIR { fid + 0x100 } else { 0xFFFF },
            access: 3,
            entries: vec![],
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut d = vec![self.files_left, self.dirs_left];
        d.extend(self.next_file.to_le_bytes());
        d.extend(self.next_dir.to_le_bytes());
        d.extend((self.entries.len() as u16).to_le_bytes());
        d.extend(self.access.to_le_bytes());
        for e in &self.entries {
            let mut b = [0u8; 12];
            let n = e.name.len().min(8);
            b[..n].copy_from_slice(&e.name.as_bytes()[..n]);
            b[8..10].copy_from_slice(&e.fid.to_le_bytes());
            b[10] = e.is_dir as u8;
            d.extend(b);
        }
        d
    }

    fn next_free(&self, dir: bool) -> u16 {
        let (first, step, count) = if dir { (ROOT_DIR + 0x100, 0x100u16, 15) } else { (self.fid + 1, 1, 0xEF) };
        (0..count)
            .map(|i| first + step * i)
            .find(|f| self.entries.iter().all(|e| e.fid != *f))
            .unwrap_or(0xFFFF)
    }
}

pub struct FileInfo {
    pub size: usize,
    pub access: Access,
}

const NOT_FOUND: Error = Error::Refused(0x6A82);

fn ok(sw: u16) -> Result<()> {
    if sw == OK { Ok(()) } else { Err(Error::Refused(sw)) }
}

fn public_fid(container: u8, slot: KeySlot) -> u16 {
    key_fid(container as u16, slot) & !1
}

impl CardEdge<'_> {
    // ---- plain files ----

    fn header(&mut self, fid: u16) -> Result<(usize, Access)> {
        let (h, sw) = self.command(0xA4, 0, 0, &fid.to_be_bytes(), Some(10))?;
        ok(sw)?;
        if h.len() < 10 {
            return Err(Error::BadData("file header"));
        }
        let w = |i: usize| u16::from_be_bytes([h[i], h[i + 1]]);
        Ok((w(2) as usize, [w(4), w(6), w(8)]))
    }

    fn exists(&mut self, fid: u16) -> Result<bool> {
        match self.header(fid) {
            Ok(_) => Ok(true),
            Err(Error::Refused(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn create(&mut self, fid: u16, size: usize, access: Access) -> Result<()> {
        if size > 0x7FFF {
            return Err(Error::BadData("file too big"));
        }
        let mut d = fid.to_be_bytes().to_vec();
        d.extend((size as u16).to_be_bytes());
        access.iter().for_each(|a| d.extend(a.to_be_bytes()));
        ok(self.command(0xE0, 0, 0, &d, None)?.1)
    }

    fn delete(&mut self, fid: u16) -> Result<()> {
        self.header(fid)?;
        ok(self.command(0xE4, 0, 0, &[], None)?.1)
    }

    fn delete_if_there(&mut self, fid: u16) -> Result<()> {
        if self.exists(fid)? { self.delete(fid) } else { Ok(()) }
    }

    fn write(&mut self, fid: u16, data: &[u8]) -> Result<()> {
        self.header(fid)?;
        for (i, part) in data.chunks(CHUNK).enumerate() {
            let at = i * CHUNK;
            ok(self.command(0xD6, (at >> 8) as u8, at as u8, part, None)?.1)?;
        }
        Ok(())
    }

    /// Writes a file, making it again when the old one is too small.
    fn write_growing(&mut self, fid: u16, data: &[u8], fresh: Access) -> Result<()> {
        match self.header(fid) {
            Ok((size, _)) if size >= data.len() => {}
            Ok((_, access)) => {
                self.delete(fid)?;
                self.create(fid, data.len() + 0x20, access)?;
            }
            Err(Error::Refused(0x6A82)) => self.create(fid, data.len(), fresh)?,
            Err(e) => return Err(e),
        }
        self.write(fid, data)
    }

    // ---- named files in folders ----

    fn folder(&mut self, name: &str) -> Result<Folder> {
        let root = Folder::parse(ROOT_DIR, &self.read_file(ROOT_DIR)?)?;
        if name.is_empty() {
            return Ok(root);
        }
        let e = root.entries.iter().find(|e| e.is_dir && e.name == name).ok_or(Error::Refused(0x6A83))?;
        let fid = e.fid;
        Folder::parse(fid, &self.read_file(fid)?)
    }

    fn save_folder(&mut self, f: &Folder) -> Result<()> {
        self.write_growing(f.fid, &f.bytes(), [EVERYONE, 3, 0])
    }

    fn find(&mut self, folder: &str, name: &str) -> Result<u16> {
        if folder.is_empty() && name == "cardcf" {
            return if self.exists(FRESHNESS)? { Ok(FRESHNESS) } else { Err(NOT_FOUND) };
        }
        let f = self.folder(folder)?;
        f.entries.iter().find(|e| !e.is_dir && e.name == name).map(|e| e.fid).ok_or(NOT_FOUND)
    }

    pub fn list(&mut self, folder: &str) -> Result<Vec<String>> {
        let f = self.folder(folder)?;
        let mut names: Vec<_> = f.entries.into_iter().filter(|e| !e.is_dir).map(|e| e.name).collect();
        if folder.is_empty() && self.exists(FRESHNESS)? {
            names.push("cardcf".into());
        }
        Ok(names)
    }

    pub fn read_named(&mut self, folder: &str, name: &str) -> Result<Vec<u8>> {
        let fid = self.find(folder, name)?;
        let raw = self.read_file(fid)?;
        let [lo, hi, body @ ..] = &raw[..] else { return Err(Error::BadData("file length")) };
        let len = u16::from_le_bytes([*lo, *hi]) as usize;
        Ok(body[..len.min(body.len())].to_vec())
    }

    pub fn write_named(&mut self, folder: &str, name: &str, data: &[u8]) -> Result<()> {
        let fid = self.find(folder, name)?;
        let mut raw = (data.len() as u16).to_le_bytes().to_vec();
        raw.extend_from_slice(data);
        self.write_growing(fid, &raw, READ_ALL_USER_WRITE)
    }

    pub fn file_info(&mut self, folder: &str, name: &str) -> Result<FileInfo> {
        let fid = self.find(folder, name)?;
        let (_, access) = self.header(fid)?;
        let (len, sw) = self.command(0xB0, 0, 0, &[], Some(2))?;
        // A file the caller may not read still has a size: unknown, so zero.
        let size = match (sw, &len[..]) {
            (OK, [lo, hi, ..]) => u16::from_le_bytes([*lo, *hi]) as usize,
            _ => 0,
        };
        Ok(FileInfo { size, access })
    }

    pub fn add_file(&mut self, folder: &str, name: &str, size: usize, access: Access) -> Result<()> {
        if folder.is_empty() && name == "cardcf" {
            return self.create(FRESHNESS, size + 2, access);
        }
        let mut f = self.folder(folder)?;
        if f.entries.iter().any(|e| e.name == name) {
            return Err(Error::Refused(0x6A89));
        }
        if f.files_left == 0 {
            return Err(Error::Refused(0x6A84));
        }
        let fid = f.next_free(false);
        // Leftovers of an interrupted write must not block the new file.
        self.delete_if_there(fid)?;
        self.create(fid, size + 2, access)?;
        self.write(fid, &[0, 0])?;
        f.entries.push(DirEntry { name: name.into(), fid, is_dir: false });
        f.files_left -= 1;
        f.next_file = f.next_free(false);
        self.save_folder(&f)
    }

    pub fn remove_file(&mut self, folder: &str, name: &str) -> Result<()> {
        if folder.is_empty() && name == "cardcf" {
            return self.delete(FRESHNESS);
        }
        let mut f = self.folder(folder)?;
        let i = f.entries.iter().position(|e| !e.is_dir && e.name == name).ok_or(NOT_FOUND)?;
        let e = f.entries.remove(i);
        self.delete_if_there(e.fid)?;
        f.files_left = f.files_left.saturating_add(1);
        f.next_file = f.next_free(false);
        self.save_folder(&f)?;
        if let Some((slot, n)) = cert_slot(name).filter(|_| folder == KEY_FOLDER) {
            self.drop_record(cert_record(n, slot))?;
        }
        Ok(())
    }

    pub fn add_folder(&mut self, name: &str, access: u16) -> Result<()> {
        let mut root = self.folder("")?;
        if root.entries.iter().any(|e| e.name == name) {
            return Err(Error::Refused(0x6A89));
        }
        if root.dirs_left == 0 {
            return Err(Error::Refused(0x6A84));
        }
        let mut f = Folder::empty(root.next_free(true));
        f.access = access;
        self.delete_if_there(f.fid)?;
        self.create(f.fid, 10 + 0xC0, [EVERYONE, 3, 0])?;
        self.write(f.fid, &f.bytes())?;
        root.entries.push(DirEntry { name: name.into(), fid: f.fid, is_dir: true });
        root.dirs_left -= 1;
        root.next_dir = root.next_free(true);
        self.save_folder(&root)
    }

    pub fn remove_folder(&mut self, name: &str) -> Result<()> {
        if !self.folder(name)?.entries.is_empty() {
            return Err(Error::Refused(0x6A8A));
        }
        let mut root = self.folder("")?;
        let i = root.entries.iter().position(|e| e.is_dir && e.name == name).ok_or(Error::Refused(0x6A83))?;
        let e = root.entries.remove(i);
        self.delete(e.fid)?;
        root.dirs_left = root.dirs_left.saturating_add(1);
        root.next_dir = root.next_free(true);
        self.save_folder(&root)
    }

    /// Counts a change, so programs that remember the card's content look again.
    pub fn mark_changed(&mut self) -> Result<()> {
        let mut c = match self.read_named("", "cardcf") {
            Ok(c) if c.len() >= 6 => c,
            Ok(_) | Err(Error::Refused(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        for at in [2, 4] {
            let n = u16::from_le_bytes([c[at], c[at + 1]]).wrapping_add(1);
            c[at..at + 2].copy_from_slice(&n.to_le_bytes());
        }
        self.write_named("", "cardcf", &c)
    }

    // ---- the card's list of objects ----

    /// None when the card carries no list.
    pub fn index(&mut self) -> Result<Option<Vec<u16>>> {
        let d = match self.read_file(INDEX) {
            Ok(d) => d,
            Err(Error::Refused(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let words: Vec<u16> = d.chunks_exact(2).map(|w| u16::from_le_bytes([w[0], w[1]])).collect();
        let (count, fids) = words.split_first().ok_or(Error::BadData("object list"))?;
        Ok(Some(fids.iter().copied().take(*count as usize).collect()))
    }

    fn save_index(&mut self, fids: &[u16]) -> Result<()> {
        let mut d = (fids.len() as u16).to_le_bytes().to_vec();
        fids.iter().for_each(|f| d.extend(f.to_le_bytes()));
        self.write_growing(INDEX, &d, [EVERYONE, 3, 0])
    }

    pub fn record(&mut self, fid: u16) -> Result<Record> {
        Record::parse(&self.read_file(fid)?)
    }

    pub fn save_record(&mut self, fid: u16, r: &Record) -> Result<()> {
        let Some(mut list) = self.index()? else { return Ok(()) };
        self.delete_if_there(fid)?;
        let d = r.bytes();
        self.create(fid, d.len(), [EVERYONE, 3, 0])?;
        self.write(fid, &d)?;
        if !list.contains(&fid) {
            list.push(fid);
            self.save_index(&list)?;
        }
        Ok(())
    }

    fn drop_record(&mut self, fid: u16) -> Result<()> {
        let Some(mut list) = self.index()? else { return Ok(()) };
        self.delete_if_there(fid)?;
        if list.contains(&fid) {
            list.retain(|f| *f != fid);
            self.save_index(&list)?;
        }
        Ok(())
    }

    // ---- about the card ----

    pub fn abilities(&mut self) -> Result<Abilities> {
        let (d, sw) = self.own_command(0xAA, 0, 0, &[], Some(0))?;
        ok(sw)?;
        Abilities::parse(&d)
    }

    pub fn card_name(&mut self) -> Result<CardName> {
        let d = self.read_file(CARD_INFO)?;
        if d.len() < 0x30 {
            return Err(Error::BadData("card name"));
        }
        Ok(CardName { label: d[..0x20].to_vec(), serial: d[0x20..0x30].to_vec() })
    }

    pub fn random(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let want = (len - out.len()).min(CHUNK);
            let (d, sw) = self.command(0x84, 0, 0, &[], Some(want as u8))?;
            ok(sw)?;
            if d.is_empty() {
                return Err(Error::BadData("random numbers"));
            }
            out.extend(d);
        }
        out.truncate(len);
        Ok(out)
    }

    /// The first 9 bytes are the general settings, then 13 bytes for each of 7 PINs.
    pub fn pin_setup(&mut self) -> Result<Vec<u8>> {
        match self.read_file(PIN_SETUP) {
            Err(Error::Refused(_)) => Ok(default_pin_setup()),
            other => other,
        }
    }

    pub fn save_pin_setup(&mut self, setup: &[u8]) -> Result<()> {
        self.write_growing(PIN_SETUP, setup, [EVERYONE, 2, 0])
    }

    // ---- PINs and the admin key ----

    /// Role 1 is the user, 2 the admin, 3 to 7 extra PINs.
    pub fn verify_role(&mut self, role: u8, pin: &[u8]) -> Result<()> {
        let mut block = pad_pin(pin)?;
        self.pin_used = true;
        let r = self.command(0x20, 0, 0x80 | (role - 1), &block, None);
        zeroize::Zeroize::zeroize(&mut block);
        pin_result(r?.1)
    }

    pub fn change_role_pin(&mut self, role: u8, old: &[u8], new: &[u8]) -> Result<()> {
        let mut both = [pad_pin(old)?, pad_pin(new)?].concat();
        self.pin_used = true;
        let r = self.command(0x24, 0, 0x80 | (role - 1), &both, None);
        zeroize::Zeroize::zeroize(&mut both);
        pin_result(r?.1)
    }

    /// Gives a PIN a new value without the old one. Needs the admin key first.
    pub fn set_role_pin(&mut self, role: u8, new: &[u8]) -> Result<()> {
        let mut block = pad_pin(new)?;
        let r = self.command(0x24, 1, 0x80 | (role - 1), &block, None);
        zeroize::Zeroize::zeroize(&mut block);
        ok(r?.1)
    }

    /// Gives a locked PIN a new value and all its tries. Needs the admin key first.
    pub fn unlock_role_pin(&mut self, role: u8, new: &[u8]) -> Result<()> {
        let mut block = pad_pin(new)?;
        let r = self.command(0x2C, 2, 0x80 | (role - 1), &block, None);
        zeroize::Zeroize::zeroize(&mut block);
        ok(r?.1)
    }

    pub fn tries_left(&mut self, role: u8) -> Result<Option<u8>> {
        let (_, sw) = self.command(0x20, 0, 0x80 | (role - 1), &[], None)?;
        Ok(match sw {
            0x6983 => Some(0),
            sw if sw & 0xFFF0 == 0x63C0 => Some(sw as u8 & 0x0F),
            _ => None,
        })
    }

    pub fn challenge(&mut self, len: u8) -> Result<Vec<u8>> {
        let (c, sw) = self.command(0x84, 0, 0, &[], Some(len))?;
        ok(sw)?;
        Ok(c)
    }

    pub fn answer(&mut self, response: &[u8]) -> Result<()> {
        self.answer_as(2, response)
    }

    pub fn answer_as(&mut self, role: u8, response: &[u8]) -> Result<()> {
        self.pin_used = true;
        pin_result(self.command(0x82, 0, 0x80 | (role - 1), response, None)?.1)
    }

    /// Proves knowledge of the admin key without sending it.
    pub fn admin_login(&mut self, key: &[u8]) -> Result<()> {
        let c = self.challenge(if key.len() == 24 { 8 } else { 16 })?;
        self.answer(&answer_challenge(key, &c)?)
    }

    pub fn set_admin_key(&mut self, key: &[u8]) -> Result<()> {
        self.set_role_key(2, key, false)
    }

    /// `unlocking` also gives the key all its tries back.
    pub fn set_role_key(&mut self, role: u8, key: &[u8], unlocking: bool) -> Result<()> {
        ok(self.own_command(0xD8, 1 + unlocking as u8, 0x80 | (role - 1), key, None)?.1)
    }

    /// `roles` has a bit for each role to log out; zero means all.
    pub fn log_out(&mut self, roles: u8) -> Result<()> {
        ok(self.own_command(0x22, 0, roles, &[], None)?.1)
    }

    // ---- keys ----

    pub fn key_use(&mut self, fid: u16) -> Result<u8> {
        let [hi, lo] = fid.to_be_bytes();
        let (d, sw) = self.command(0xCA, 1, 6, &[0x95, 0x07, hi, lo, 0, 0, 0, 0, 0], Some(1))?;
        ok(sw)?;
        d.first().copied().ok_or(Error::BadData("key use"))
    }

    pub fn public_key(&mut self, fid: u16) -> Result<PublicKey> {
        parse_public(&self.read_file(fid)?)
    }

    /// Finds or adds a place for a key and writes its size there.
    pub fn reserve_container(&mut self, slot: KeySlot, bits: u16) -> Result<u8> {
        let mut map = self.read_named(KEY_FOLDER, CMAP)?;
        map.truncate(map.len() / CMAP_RECORD * CMAP_RECORD);
        let used = |m: &[u8], i: usize| m[i * CMAP_RECORD + CMAP_FLAGS];
        let count = map.len() / CMAP_RECORD;
        let has_default = (0..count).any(|i| used(&map, i) & 2 != 0);
        let i = (0..count).find(|i| used(&map, *i) & 1 == 0).unwrap_or(count);
        if i > 99 {
            return Err(Error::Refused(0x6A84));
        }
        map.resize(map.len().max((i + 1) * CMAP_RECORD), 0);
        let rec = &mut map[i * CMAP_RECORD..][..CMAP_RECORD];
        rec.fill(0);
        for (at, c) in new_name()?.encode_utf16().take(39).enumerate() {
            rec[at * 2..at * 2 + 2].copy_from_slice(&c.to_le_bytes());
        }
        rec[CMAP_FLAGS] = if has_default { 1 } else { 3 };
        let at = if slot == KeySlot::Exchange { CMAP_KX_BITS } else { CMAP_SIG_BITS };
        rec[at..at + 2].copy_from_slice(&bits.to_le_bytes());
        self.write_named(KEY_FOLDER, CMAP, &map)?;
        Ok(i as u8)
    }

    /// Frees a container's place in the map.
    pub fn release_container(&mut self, container: u8) -> Result<()> {
        let mut map = self.read_named(KEY_FOLDER, CMAP)?;
        if let Some(rec) = map.chunks_exact_mut(CMAP_RECORD).nth(container as usize) {
            rec.fill(0);
            self.write_named(KEY_FOLDER, CMAP, &map)?;
        }
        Ok(())
    }

    fn clear_key(&mut self, container: u8, slot: KeySlot, base: u16) -> Result<()> {
        let public = base | public_fid(container, slot) & 0x0FFF;
        self.delete_if_there(public)?;
        self.delete_if_there(public | 1)
    }

    /// Notes which PIN guards a container, unless a note is there already.
    fn note_pin(&mut self, container: u8, base: u16, pin: u8) -> Result<()> {
        let fid = pin_note(container, base);
        if self.exists(fid)? {
            return Ok(());
        }
        self.create(fid, 4, [EVERYONE, 3, 0])?;
        self.write(fid, &[pin, 0, 0, 0])
    }

    /// The PIN that guards a container: 1 is the user's. The original refuses a
    /// container without a note; here it counts as the user's.
    pub fn key_pin(&mut self, container: u8) -> Result<u32> {
        for base in [0x6000, 0x4000] {
            match self.read_file(pin_note(container, base)) {
                Ok(d) => return Ok(d.iter().take(4).rev().fold(0, |n, b| n << 8 | *b as u32)),
                Err(Error::Refused(0x6A82)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(1)
    }

    pub fn set_key_pin(&mut self, container: u8, pin: u8) -> Result<()> {
        let rsa = pin_note(container, 0x6000);
        let fid = if self.exists(rsa)? { rsa } else { pin_note(container, 0x4000) };
        self.write(fid, &[pin, 0, 0, 0])
    }

    pub fn make_rsa(&mut self, container: u8, slot: KeySlot, bits: u16) -> Result<()> {
        self.make_rsa_for(container, slot, bits, 1)
    }

    /// `pin` is the PIN that will guard the key.
    pub fn make_rsa_for(&mut self, container: u8, slot: KeySlot, bits: u16, pin: u8) -> Result<()> {
        let a = self.abilities()?;
        let i = RSA_SIZES.iter().position(|s| *s == bits && a.rsa_make.contains(s));
        let i = i.ok_or(Error::Refused(0x6A81))?;
        self.clear_key(container, slot, 0x6000)?;
        let public = public_fid(container, slot);
        let (pub_use, key_use) = if slot == KeySlot::Exchange { (0x11, 6) } else { (0x10, 4) };
        let algorithm = (i * 2) as u8 + a.split_import[i] as u8;
        let d = key_request(algorithm, public, [EVERYONE, 3, EVERYONE], pub_use, key_use);
        ok(self.own_command(0x46, 0, 0, &d, None)?.1)?;
        self.note_pin(container, 0x6000, pin)?;
        self.record_keys(container, slot, public, 0x8000, true)
    }

    pub fn make_ec(&mut self, container: u8, curve: Curve, sign: bool, derive: bool) -> Result<()> {
        let uses = (derive as u8) << 1 | (sign as u8) << 2;
        self.make_ec_for(container, KeySlot::Signature, curve, 0x10, uses, 1)
    }

    pub fn make_ec_for(&mut self, container: u8, slot: KeySlot, curve: Curve, pub_use: u8, key_use: u8, pin: u8) -> Result<()> {
        if !self.abilities()?.ec_make.contains(&(curve.bits() as u16)) {
            return Err(Error::Refused(0x6A81));
        }
        self.clear_key(container, slot, 0x4000)?;
        let public = 0x4000 | public_fid(container, slot) & 0x0FFF;
        let mut d = key_request(8 + curve_step(curve), public, [EVERYONE, 1, EVERYONE], pub_use, key_use);
        d.extend_from_slice(curve.params());
        ok(self.own_command(0x46, 0, 0, &d, None)?.1)?;
        self.note_pin(container, 0x4000, pin)?;
        self.record_keys(container, slot, public, 0x9000, true)
    }

    /// Brings in a P-384 key, the only curve the original's Windows driver takes.
    pub fn import_ec(&mut self, container: u8, slot: KeySlot, point: &[u8], secret: &[u8], pin: u8) -> Result<()> {
        let curve = Curve::P384;
        if !self.abilities()?.ec.contains(&(curve.bits() as u16)) {
            return Err(Error::Refused(0x6A81));
        }
        if curve.public(secret).ok().as_deref() != Some(point) {
            return Err(Error::BadData("key pair"));
        }
        self.clear_key(container, slot, 0x4000)?;
        let public = 0x4000 | public_fid(container, slot) & 0x0FFF;
        let (pub_use, key_use) = if slot == KeySlot::Exchange { (0x11, 6) } else { (0x10, 4) };
        let pub_blob = ec_blob([0, 0x15, pub_use], public | 1, &ec::P384_NUMBERS, point);
        let mut blob = ec_blob([0, 0x16, key_use], public, &ec::P384_NUMBERS, secret);
        self.create(public, pub_blob.len(), [EVERYONE, 1, EVERYONE])?;
        self.create(public | 1, blob.len(), [0, 1, 1])?;
        self.write(public, &pub_blob)?;
        let r = self.write(public | 1, &blob);
        zeroize::Zeroize::zeroize(&mut blob);
        r?;
        self.note_pin(container, 0x4000, pin)?;
        self.record_keys(container, slot, public, 0x9000, false)
    }

    pub fn import_rsa(&mut self, container: u8, slot: KeySlot, k: &RsaParts) -> Result<()> {
        self.import_rsa_for(container, slot, k, 1)
    }

    pub fn import_rsa_for(&mut self, container: u8, slot: KeySlot, k: &RsaParts, pin: u8) -> Result<()> {
        let bits = (k.n.len() * 8) as u16;
        let i = RSA_SIZES.iter().position(|s| *s == bits).ok_or(Error::Refused(0x6A81))?;
        let split = self.abilities()?.split_import[i];
        self.clear_key(container, slot, 0x6000)?;
        let public = public_fid(container, slot);
        let pub_blob = rsa_public_blob(&k.n, &k.e, slot, public | 1);
        let fill = |v: &[u8], n: usize| [vec![0; n.saturating_sub(v.len())], v.to_vec()].concat();
        let mut blob = vec![0, if split { [1, 4, 13, 15] } else { [0, 3, 17, 18] }[i]];
        blob.push(if slot == KeySlot::Exchange { 3 } else { 2 });
        blob.extend(public.to_be_bytes());
        let parts = if split {
            // Estimate: five parts, each with its length, in this order.
            let half = k.n.len() / 2;
            vec![fill(&k.p, half), fill(&k.q, half), fill(&k.qinv, half), fill(&k.dp, half), fill(&k.dq, half)]
        } else {
            vec![k.n.clone(), fill(&k.d, k.n.len())]
        };
        for p in parts {
            blob.extend((p.len() as u16).to_be_bytes());
            blob.extend(p);
        }
        self.create(public, pub_blob.len(), [EVERYONE, 1, EVERYONE])?;
        self.create(public | 1, blob.len(), [0, 1, 1])?;
        self.write(public, &pub_blob)?;
        let r = self.write(public | 1, &blob);
        zeroize::Zeroize::zeroize(&mut blob);
        r?;
        self.note_pin(container, 0x6000, pin)?;
        self.record_keys(container, slot, public, 0x8000, false)
    }

    fn record_keys(&mut self, container: u8, slot: KeySlot, public: u16, base: u16, local: bool) -> Result<()> {
        let id = self.default_id(container)?;
        let at = base | (container as u16) << 4 | (slot as u16) << 2;
        for private in [0u16, 1] {
            let kind = if private == 0 { KIND_PUBLIC } else { KIND_PRIVATE };
            let r = Record { kind, object: public | private, id: id.clone(), local, ..Default::default() };
            self.save_record(at | private, &r)?;
        }
        Ok(())
    }

    /// The id a key gets when nobody chose one, made from its container's name.
    pub fn default_id(&mut self, container: u8) -> Result<Vec<u8>> {
        let map = match self.read_named(KEY_FOLDER, CMAP) {
            Ok(m) => m,
            Err(Error::Refused(_)) => vec![],
            Err(e) => return Err(e),
        };
        let name = map.chunks_exact(CMAP_RECORD).nth(container as usize).map_or(String::new(), |r| {
            let w: Vec<u16> = r[..80].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(w.split(|c| *c == 0).next().unwrap_or(&[]))
        });
        // Estimate: SHA-1, and the number being the container's.
        Ok(crypto::Hash::Sha1.digest(format!("KEY_ID_{name}_{container:04}").as_bytes()))
    }

    pub fn delete_keys(&mut self, container: u8) -> Result<bool> {
        let a = self.delete_key_files(container, KeySlot::Exchange)?;
        Ok(self.delete_key_files(container, KeySlot::Signature)? || a)
    }

    fn delete_key_files(&mut self, container: u8, slot: KeySlot) -> Result<bool> {
        let mut any = false;
        for (base, records) in [(0x6000, 0x8000), (0x4000, 0x9000)] {
            let public = base | public_fid(container, slot) & 0x0FFF;
            if self.exists(public)? || self.exists(public | 1)? {
                any = true;
                self.clear_key(container, slot, base)?;
                let at = records | (container as u16) << 4 | (slot as u16) << 2;
                self.drop_record(at)?;
                self.drop_record(at | 1)?;
                // The PIN note goes with the container's last key.
                let other = base | (container as u16) << 4 | if slot == KeySlot::Exchange { 8 } else { 4 };
                if !self.exists(other)? {
                    self.delete_if_there(pin_note(container, base))?;
                }
            }
        }
        Ok(any)
    }

    fn choose_key(&mut self, usage: u8, algorithm: u8, key: u16) -> Result<()> {
        let [hi, lo] = key.to_be_bytes();
        ok(self.command(0x22, 0x41, usage, &[0x80, 1, algorithm, 0x84, 2, hi, lo], None)?.1)
    }

    /// Runs the private key on a block; padding is still there afterwards.
    pub fn decrypt(&mut self, key: u16, block: &[u8]) -> Result<Vec<u8>> {
        self.choose_key(0xB6, 0, key)?;
        let (d, sw) = match block.len() {
            0 => return Err(Error::BadData("block to decrypt")),
            1..=254 => self.command(0x2A, 0x80, 0x86, &[&[0], block].concat(), Some(0))?,
            256 => self.command(0x2A, 0x80, block[0], &block[1..], Some(0))?,
            _ => self.command_long(0x2A, 0x80, 0x86, &[&[0], block].concat())?,
        };
        if block.len() == 256 && d.len() == 254 {
            return Ok([&d[..], &sw.to_be_bytes()].concat());
        }
        ok(sw)?;
        Ok(d)
    }

    /// Signs with an elliptic-curve key; the answer is two numbers of `size` bytes.
    pub fn sign_ec(&mut self, key: u16, digest: &[u8], size: usize) -> Result<Vec<u8>> {
        if digest.len() > size {
            return Err(Error::BadData("digest length"));
        }
        self.choose_key(0xB6, 0x18, key)?;
        // The card takes at most 64 bytes, zeros in front.
        let width = size.min(64);
        let mut block = vec![0u8; width.saturating_sub(digest.len())];
        block.extend_from_slice(digest);
        let (d, sw) = self.command(0x2A, 0x9E, 0, &block, Some(0))?;
        ok(sw)?;
        ec::raw_signature(&d, size)
    }

    /// Agrees on a secret with another party's point. The card only gives out a
    /// digest of it: 1 is SHA-1, 4 SHA-256, 5 SHA-384.
    pub fn derive(&mut self, key: u16, point: &[u8], hash: u8, before: &[u8], after: &[u8]) -> Result<Vec<u8>> {
        self.agree(key, point)?;
        let r = self.derived(hash, before, after);
        // Always make the card forget the secret.
        let forgotten = self.forget_agreement();
        let out = r?;
        forgotten?;
        Ok(out)
    }

    /// First half of `derive`: the card works out the secret and keeps it.
    pub fn agree(&mut self, key: u16, point: &[u8]) -> Result<()> {
        self.choose_key(0xA6, 0x30, key)?;
        ok(self.command(0x2A, 0x80, 0x9C, point, None)?.1)
    }

    pub fn derived(&mut self, hash: u8, before: &[u8], after: &[u8]) -> Result<Vec<u8>> {
        if before.len() + after.len() > 249 {
            return Err(Error::BadData("data around the secret"));
        }
        let mut d = vec![1, hash, 0x10, before.len() as u8];
        d.extend_from_slice(before);
        d.extend([0x11, after.len() as u8]);
        d.extend_from_slice(after);
        let (out, sw) = self.command(0xCA, 1, 8, &d, Some(0))?;
        ok(sw)?;
        Ok(out)
    }

    pub fn forget_agreement(&mut self) -> Result<()> {
        ok(self.command(0xCA, 1, 9, &[], None)?.1)
    }

    // ---- certificates ----

    pub fn save_certificate(&mut self, container: u8, slot: KeySlot, der: &[u8], label: &[u8], id: &[u8], subject: &[u8]) -> Result<u16> {
        let name = cert_name(container, slot);
        match self.remove_file(KEY_FOLDER, &name) {
            Ok(()) | Err(Error::Refused(0x6A82)) => {}
            Err(e) => return Err(e),
        }
        let data = pack_cert(der)?;
        self.add_file(KEY_FOLDER, &name, data.len(), READ_ALL_USER_WRITE)?;
        self.write_named(KEY_FOLDER, &name, &data)?;
        let object = self.find(KEY_FOLDER, &name)?;
        let fid = cert_record(container, slot);
        let r = Record { kind: KIND_CERT, object, label: label.into(), id: id.into(), subject: subject.into(), local: false };
        self.save_record(fid, &r)?;
        self.mark_changed()?;
        Ok(fid)
    }

    /// Puts a certificate that was written as a plain file on the card's list,
    /// with the id of its key, so programs using the other interface see it.
    pub fn list_certificate(&mut self, name: &str) -> Result<()> {
        let Some((slot, container)) = cert_slot(name) else { return Ok(()) };
        let object = self.find(KEY_FOLDER, name)?;
        let mut r = Record { kind: KIND_CERT, object, ..Default::default() };
        let mut key = 0x9001;
        if let Ok(der) = self.certificate_at(object) {
            if crypto::public_key(&der).is_ok() {
                key = 0x8001;
            }
            if let Ok(i) = crate::CertInfo::read(&CardCert { slot, der, key_fid: None, key_bits: 0 }) {
                (r.label, r.subject) = (i.subject.into_bytes(), i.subject_der);
            }
        }
        r.id = match self.record(key | (container as u16) << 4 | (slot as u16) << 2) {
            Ok(k) => k.id,
            Err(Error::Refused(_)) => vec![],
            Err(e) => return Err(e),
        };
        self.save_record(cert_record(container, slot), &r)
    }

    pub fn certificate_at(&mut self, fid: u16) -> Result<Vec<u8>> {
        unpack_cert(&self.read_file(fid)?)
    }

    pub fn delete_certificate(&mut self, container: u8, slot: KeySlot) -> Result<()> {
        self.remove_file(KEY_FOLDER, &cert_name(container, slot))
    }

    // ---- preparing a card ----

    pub fn set_label(&mut self, admin: &[u8], label: &[u8; 32]) -> Result<()> {
        self.admin_login(admin)?;
        let mut d = self.read_file(CARD_INFO)?;
        d.resize(0x34, 0);
        d[..32].copy_from_slice(label);
        self.write(CARD_INFO, &d)
    }

    /// Wipes keys and files and gives every PIN its factory value (0000).
    pub fn prepare(&mut self, admin: &[u8]) -> Result<()> {
        self.admin_login(admin)?;
        if !self.exists(ROOT_DIR)? {
            self.create(PIN_SETUP, default_pin_setup().len(), [EVERYONE, 2, 0])?;
            self.create(ROOT_DIR, 0xCA, [EVERYONE, 3, 0])?;
            self.write(ROOT_DIR, &Folder::empty(ROOT_DIR).bytes())?;
            self.create(CARD_INFO, 0x34, [EVERYONE, 3, 0])?;
            self.create(INDEX, 0x22, [EVERYONE, 3, 0])?;
            self.write(INDEX, &[0; 0x22])?;
        }
        for role in [1u8, 3, 4, 5, 6, 7] {
            match self.set_role_pin(role, b"0000") {
                // Extra PINs are optional; the user's isn't.
                Err(Error::Refused(_)) if role != 1 => {}
                other => other?,
            }
        }
        if self.exists(PIN_SETUP)? {
            self.write(PIN_SETUP, &default_pin_setup())?;
        }
        // Key files belong to the user, so that role is needed as well.
        self.verify_role(1, b"0000")?;
        let map = match self.read_named(KEY_FOLDER, CMAP) {
            Err(Error::Refused(_)) => vec![],
            other => other?,
        };
        for c in 0..(map.len() / CMAP_RECORD) as u8 {
            self.delete_keys(c)?;
        }
        for folder in [KEY_FOLDER, DATA_FOLDER, ""] {
            let names = match self.list(folder) {
                Ok(n) => n,
                Err(Error::Refused(_)) => continue,
                Err(e) => return Err(e),
            };
            for n in names {
                self.remove_file(folder, &n)?;
            }
            if !folder.is_empty() {
                self.remove_folder(folder)?;
            }
        }
        for e in self.data_entries()? {
            self.delete_if_there(e.fid)?;
        }
        self.save_data_entries(&[])?;
        for (name, data) in [("cardid", crypto::random(16)?), ("cardcf", vec![0; 6]), ("cardapps", b"mscp\0\0\0\0".to_vec())] {
            self.add_file("", name, data.len(), READ_ALL_USER_WRITE)?;
            self.write_named("", name, &data)?;
        }
        self.add_folder(KEY_FOLDER, 3)?;
        self.add_file(KEY_FOLDER, CMAP, 0, READ_ALL_USER_WRITE)?;
        self.add_folder(DATA_FOLDER, 3)
    }
}

fn pad_pin(pin: &[u8]) -> Result<Vec<u8>> {
    if pin.len() > PIN_LEN {
        return Err(Error::PinFormat);
    }
    let mut b = pin.to_vec();
    b.resize(PIN_LEN, 0);
    Ok(b)
}

fn default_pin_setup() -> Vec<u8> {
    let mut d = vec![2, 1];
    d.extend([1; 7]);
    for role in 1..=7u8 {
        let admin = role == 2;
        // Kind, purpose, who may change it, who may unlock it, then zeros.
        d.extend([if admin { 2 } else { 0 }, if admin { 4 } else { 0 }, 1 << role | 4, if admin { 0 } else { 4 }]);
        d.extend([0; 9]);
    }
    d
}

pub fn cert_name(container: u8, slot: KeySlot) -> String {
    format!("{}{container:02}", if slot == KeySlot::Exchange { "kxc" } else { "ksc" })
}

pub fn cert_slot(name: &str) -> Option<(KeySlot, u8)> {
    let slot = match name.get(..3)? {
        "kxc" => KeySlot::Exchange,
        "ksc" => KeySlot::Signature,
        _ => return None,
    };
    let digits = &name[3..];
    if digits.len() != 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((slot, digits.parse().ok()?))
}

fn cert_record(container: u8, slot: KeySlot) -> u16 {
    0x8003 | (container as u16) << 4 | (slot as u16) << 2
}

/// Which container and kind of key a file or record number stands for.
pub fn place_of(fid: u16) -> (u8, KeySlot) {
    let slot = if fid >> 2 & 3 == 1 { KeySlot::Exchange } else { KeySlot::Signature };
    ((fid >> 4) as u8, slot)
}

fn key_request(algorithm: u8, public: u16, access: Access, pub_use: u8, key_use: u8) -> Vec<u8> {
    let mut d = vec![algorithm];
    for w in [public, public | 1, access[0], access[1], access[2]] {
        d.extend(w.to_be_bytes());
    }
    d.push(pub_use);
    for w in [0u16, access[1], 1] {
        d.extend(w.to_be_bytes());
    }
    d.push(key_use);
    d
}

pub(crate) fn rsa_public_blob(n: &[u8], e: &[u8], slot: KeySlot, private: u16) -> Vec<u8> {
    let kind = match n.len() {
        256 => 5,
        384 => 14,
        512 => 16,
        _ => 2,
    };
    let mut d = vec![0, kind, if slot == KeySlot::Exchange { 3 } else { 2 }];
    d.extend(private.to_be_bytes());
    for p in [n, e] {
        d.extend((p.len() as u16).to_be_bytes());
        d.extend_from_slice(p);
    }
    d
}

fn pin_note(container: u8, base: u16) -> u16 {
    base | (container as u16) << 4 | 0x0F
}

/// Where a curve stands in the applet's own order; key kinds count from it.
fn curve_step(curve: Curve) -> u8 {
    match curve {
        Curve::P256 => 0,
        Curve::P384 => 1,
        Curve::P521 => 3,
    }
}

/// `last` is the key's point or its secret number; the numbers before it are
/// the field, the curve's two numbers, base point, order and cofactor.
fn ec_blob(head: [u8; 3], partner: u16, numbers: &[&[u8]; 6], last: &[u8]) -> Vec<u8> {
    let mut d = head.to_vec();
    d.extend(partner.to_be_bytes());
    for part in numbers.iter().chain([&last]) {
        d.extend((part.len() as u16).to_be_bytes());
        d.extend_from_slice(part);
    }
    d
}

pub(crate) fn ec_public_blob(curve: Curve, point: &[u8], private: u16, pub_use: u8) -> Vec<u8> {
    ec_blob([0, 0x13 + 2 * curve_step(curve), pub_use], private, &[&[]; 6], point)
}

fn parse_public(d: &[u8]) -> Result<PublicKey> {
    let bad = Error::BadData("public key");
    let kind = *d.get(1).ok_or(bad.clone())?;
    let mut at = 5;
    let mut part = || -> Result<Vec<u8>> {
        let len = d.get(at..at + 2).ok_or(bad.clone())?;
        let len = u16::from_be_bytes([len[0], len[1]]) as usize;
        let v = d.get(at + 2..at + 2 + len).ok_or(bad.clone())?.to_vec();
        at += 2 + len;
        Ok(v)
    };
    match kind {
        2 | 5 | 0x0E | 0x10 => return Ok(PublicKey::Rsa { n: part()?, e: part()? }),
        0x13 | 0x15 | 0x17 | 0x19 | 0x1B | 0x1D | 0x1F => {}
        _ => return Err(Error::BadData("key kind")),
    }
    let field = part()?;
    for _ in 0..5 {
        part()?;
    }
    let point = part()?;
    // The numbers decide, as in the original. It also knows four rarer curves.
    let curve = Curve::ALL.into_iter().find(|c| point.len() == 1 + 2 * c.size() && (field.is_empty() || c.has_field(&field)));
    Ok(PublicKey::Ec { curve: curve.ok_or(Error::BadData("key kind"))?, point })
}

/// Certificates are stored squeezed: a marker, the full size, then zlib data.
pub(crate) fn pack_cert(der: &[u8]) -> Result<Vec<u8>> {
    let oops = |_| Error::BadData("certificate");
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(der).map_err(oops)?;
    let mut d = vec![1, 0];
    d.extend(u16::try_from(der.len()).map_err(|_| Error::BadData("certificate size"))?.to_le_bytes());
    d.extend(z.finish().map_err(oops)?);
    Ok(d)
}

fn new_name() -> Result<String> {
    let mut r = crypto::random(16)?;
    r[6] = r[6] & 0x0F | 0x40;
    r[8] = r[8] & 0x3F | 0x80;
    let h = crate::cert::hex(&r, "").to_lowercase();
    Ok(format!("{{{}-{}-{}-{}-{}}}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

// ---- data objects ----

const DATA_INDEX: u16 = 0x8201;
const DATA_FIRST: u16 = 0x8D30;
const DATA_LAST: u16 = 0x8D7F;

/// A program's own data on the card: a line in a list, and a file for the value.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DataEntry {
    /// Readable only after the PIN.
    pub private: bool,
    pub modifiable: bool,
    pub label: Vec<u8>,
    pub application: Vec<u8>,
    pub object_id: Vec<u8>,
    pub fid: u16,
}

impl DataEntry {
    fn bytes(&self) -> Result<Vec<u8>> {
        // Bit 0 says the object lives on the card, which it always does.
        let flags = 1 | (self.private as u16) << 1 | (self.modifiable as u16) << 2;
        let mut d = flags.to_le_bytes().to_vec();
        for p in [&self.label, &self.application, &self.object_id] {
            if p.len() > 64 {
                return Err(Error::BadData("data object name"));
            }
            d.push(p.len() as u8);
            d.extend_from_slice(p);
        }
        d.extend(self.fid.to_le_bytes());
        Ok([&(d.len() as u16).to_le_bytes()[..], &d].concat())
    }
}

fn parse_data(d: &[u8]) -> Result<Vec<DataEntry>> {
    let bad = Error::BadData("data object list");
    let word = |d: &[u8], at: usize| d.get(at..at + 2).map(|w| u16::from_le_bytes([w[0], w[1]]));
    let total = word(d, 0).ok_or(bad.clone())? as usize;
    let mut rest = d.get(2..2 + total).ok_or(bad.clone())?;
    let mut all = Vec::new();
    while !rest.is_empty() {
        let len = word(rest, 0).ok_or(bad.clone())? as usize;
        let one = rest.get(2..2 + len).ok_or(bad.clone())?;
        rest = &rest[2 + len..];
        let flags = word(one, 0).ok_or(bad.clone())?;
        let mut at = 2;
        let mut part = || -> Result<Vec<u8>> {
            let n = *one.get(at).ok_or(bad.clone())? as usize;
            let v = one.get(at + 1..at + 1 + n).ok_or(bad.clone())?.to_vec();
            at += 1 + n;
            Ok(v)
        };
        let (label, application, object_id) = (part()?, part()?, part()?);
        let fid = word(one, at).ok_or(bad.clone())?;
        all.push(DataEntry { private: flags & 2 != 0, modifiable: flags & 4 != 0, label, application, object_id, fid });
    }
    Ok(all)
}

impl CardEdge<'_> {
    pub fn data_entries(&mut self) -> Result<Vec<DataEntry>> {
        match self.read_file(DATA_INDEX) {
            Ok(d) => parse_data(&d),
            Err(Error::Refused(_)) => Ok(vec![]),
            Err(e) => Err(e),
        }
    }

    fn save_data_entries(&mut self, all: &[DataEntry]) -> Result<()> {
        let mut d = vec![0, 0];
        for e in all {
            d.extend(e.bytes()?);
        }
        let len = u16::try_from(d.len() - 2).map_err(|_| Error::Refused(0x6A84))?;
        d[..2].copy_from_slice(&len.to_le_bytes());
        self.write_growing(DATA_INDEX, &d, [EVERYONE, 3, 0])
    }

    pub fn data_value(&mut self, fid: u16) -> Result<Vec<u8>> {
        self.read_file(fid)
    }

    /// Adds a data object and returns the number of its file.
    pub fn add_data(&mut self, mut e: DataEntry, value: &[u8]) -> Result<u16> {
        let mut all = self.data_entries()?;
        let free = (DATA_FIRST..=DATA_LAST).find(|f| all.iter().all(|x| x.fid != *f));
        e.fid = free.ok_or(Error::Refused(0x6A84))?;
        let fid = e.fid;
        e.bytes()?;
        self.delete_if_there(fid)?;
        self.create(fid, value.len(), if e.private { [1, 1, 1] } else { [EVERYONE, 1, 1] })?;
        all.push(e);
        let r = self.write(fid, value).and_then(|()| self.save_data_entries(&all));
        if r.is_err() {
            // No half-made object: the file goes when its line can't be written.
            let _ = self.delete(fid);
        }
        r.map(|()| fid)
    }

    pub fn change_data(&mut self, e: &DataEntry, value: &[u8]) -> Result<()> {
        let mut all = self.data_entries()?;
        *all.iter_mut().find(|x| x.fid == e.fid).ok_or(NOT_FOUND)? = e.clone();
        let (size, access) = self.header(e.fid)?;
        if size != value.len() {
            self.delete(e.fid)?;
            self.create(e.fid, value.len(), access)?;
        }
        self.write(e.fid, value)?;
        self.save_data_entries(&all)
    }

    pub fn remove_data(&mut self, fid: u16) -> Result<()> {
        let mut all = self.data_entries()?;
        all.retain(|x| x.fid != fid);
        self.save_data_entries(&all)?;
        self.delete_if_there(fid)
    }

    /// Deletes one key pair and frees its place; the container's other key stays.
    pub fn delete_key(&mut self, container: u8, slot: KeySlot) -> Result<()> {
        self.delete_key_files(container, slot)?;
        let mut map = self.read_named(KEY_FOLDER, CMAP)?;
        let mut was_default = false;
        if let Some(rec) = map.chunks_exact_mut(CMAP_RECORD).nth(container as usize) {
            let at = if slot == KeySlot::Exchange { CMAP_KX_BITS } else { CMAP_SIG_BITS };
            rec[at..at + 2].fill(0);
            if rec[CMAP_SIG_BITS..CMAP_SIG_BITS + 4] == [0; 4] {
                was_default = rec[CMAP_FLAGS] & 2 != 0;
                rec.fill(0);
            }
        }
        if was_default {
            if let Some(rec) = map.chunks_exact_mut(CMAP_RECORD).find(|r| r[CMAP_FLAGS] & 1 != 0) {
                rec[CMAP_FLAGS] |= 2;
            }
        }
        self.write_named(KEY_FOLDER, CMAP, &map)?;
        self.mark_changed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_lists_survive_a_round_trip() {
        let e = DataEntry { private: true, modifiable: true, label: b"note".into(), application: b"app".into(), object_id: vec![6, 1, 9], fid: 0x8D31 };
        let one = e.bytes().unwrap();
        let d = [&(one.len() as u16).to_le_bytes()[..], &one].concat();
        assert_eq!(parse_data(&d).unwrap(), [e]);
        assert_eq!(parse_data(&[0, 0]).unwrap(), []);
        assert!(parse_data(&d[..d.len() - 1]).is_err());
        assert!(parse_data(&[4, 0, 9, 0, 1, 1]).is_err());
        assert!(DataEntry { label: vec![0; 65], ..Default::default() }.bytes().is_err());
    }
}

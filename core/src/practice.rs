//! A pretend ID card that answers the same commands as a real one, so the whole
//! path can be tried without a reader. Its keys live in an ordinary file: it
//! proves nothing about anyone's identity.

use crate::card::*;
use crate::crypto;
use crate::ec::{self, Curve};
use crate::error::{Error, Result};
use crate::token::{self, Abilities, Access, RsaParts};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::PrivateKey;
use serde::{Deserialize, Serialize};

pub const READER: &str = "Practice reader";
pub const START_PIN: &str = "1234";
/// The admin key of the practice card: 24 zero bytes, a common factory value.
pub const ADMIN_KEY: [u8; 24] = [0; 24];
const TRIES: u8 = 3;
const USER: u16 = 1;
const ADMIN: u16 = 2;
const CARD_INFO: u16 = 0x70F3;
const SPACE: usize = 0xF000;

#[derive(Serialize, Deserialize, Clone)]
struct File {
    fid: u16,
    access: Access,
    #[serde(with = "text")]
    data: Vec<u8>,
    /// What a key may be used for, as the card reports it.
    #[serde(default)]
    uses: Option<u8>,
}

mod text {
    use super::*;
    pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(v))
    }
    pub fn deserialize<'d, D: serde::Deserializer<'d>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        B64.decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PracticeState {
    pin: String,
    tries: u8,
    #[serde(default)]
    admin_key: String,
    #[serde(default)]
    admin_tries: u8,
    #[serde(default)]
    files: Vec<File>,
    /// Keys and certificates as an earlier version kept them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_in: Option<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    documents: Option<(String, String)>,
    /// Acts like an older card, which can't say what a key may be used for.
    #[serde(default)]
    pub older: bool,
}

impl PracticeState {
    pub fn create() -> Result<Self> {
        // Two independent keys; generating them side by side halves the wait.
        let other = std::thread::spawn(|| make_identity("Signing in"));
        let documents = make_identity("Documents")?;
        let signing_in = other
            .join()
            .map_err(|_| Error::Other("Couldn't make the practice card.".into()))??;
        Self::with_identities([signing_in, documents])
    }

    fn with_identities(ids: [(String, String); 2]) -> Result<Self> {
        let blank = PracticeState {
            pin: String::new(),
            tries: TRIES,
            admin_key: B64.encode(ADMIN_KEY),
            admin_tries: TRIES,
            files: vec![],
            signing_in: None,
            documents: None,
            older: false,
        };
        // The same steps prepare a real card.
        let mut v = VirtualCard::new(blank);
        let mut c = CardEdge::open(&mut v)?;
        c.prepare(&ADMIN_KEY)?;
        c.set_role_pin(1, START_PIN.as_bytes())?;
        c.verify_pin(START_PIN)?;
        for ((key, cert), slot) in ids.iter().zip([KeySlot::Exchange, KeySlot::Signature]) {
            let bad = |_| Error::BadData("practice key");
            let der = B64.decode(key).map_err(bad)?;
            let key = PrivateKey::from_pkcs8_der(&der).map_err(|_| Error::BadData("practice key"))?;
            let cert = B64.decode(cert).map_err(bad)?;
            let info = crate::CertInfo::read(&CardCert { slot, der: cert.clone(), key_fid: None, key_bits: 0 })?;
            let n = c.reserve_container(slot, 2048)?;
            c.import_rsa(n, slot, &rsa_parts(&key)?)?;
            let id = c.default_id(n)?;
            c.save_certificate(n, slot, &cert, info.subject.as_bytes(), &id, &info.subject_der)?;
        }
        let mut s = v.state;
        if let Some(f) = s.files.iter_mut().find(|f| f.fid == CARD_INFO) {
            f.data.fill(b' ');
            f.data[..13].copy_from_slice(b"Practice card");
            f.data[0x20..0x30].copy_from_slice(b"PRACTICE00000001");
        }
        Ok(s)
    }

    /// Moves a card saved by an earlier version into the current form.
    pub fn upgraded(mut self) -> Result<Self> {
        let (Some(a), Some(b)) = (self.signing_in.take(), self.documents.take()) else {
            return if self.files.is_empty() { Self::create() } else { Ok(self) };
        };
        let mut s = Self::with_identities([a, b])?;
        (s.pin, s.tries) = (self.pin, self.tries);
        Ok(s)
    }

    pub fn is_old(&self) -> bool {
        self.files.is_empty()
    }

    pub fn reset_pin(&mut self) {
        self.pin = START_PIN.into();
        self.tries = TRIES;
        self.admin_key = B64.encode(ADMIN_KEY);
        self.admin_tries = TRIES;
    }
}

/// The separate numbers of a private key, for writing it to a card.
pub fn rsa_parts(k: &PrivateKey) -> Result<RsaParts> {
    let bad = Error::BadData("private key");
    let mut k = k.clone();
    k.precompute().map_err(|_| bad.clone())?;
    let num = |v: &rsa::BoxedUint| {
        let b = v.to_be_bytes();
        b[b.iter().take_while(|x| **x == 0).count()..].to_vec()
    };
    let [p, q] = k.primes() else { return Err(bad) };
    Ok(RsaParts {
        n: k.n_bytes().to_vec(),
        e: k.e_bytes().to_vec(),
        d: num(k.d()),
        p: num(p),
        q: num(q),
        dp: num(k.dp().ok_or(bad.clone())?),
        dq: num(k.dq().ok_or(bad.clone())?),
        qinv: num(&k.crt_coefficient().ok_or(bad)?),
    })
}

/// Puts a private key together from its numbers.
pub fn rsa_key(n: &[u8], e: &[u8], d: &[u8], primes: &[&[u8]]) -> Result<PrivateKey> {
    let primes = primes.iter().map(|p| crypto::uint(p)).collect::<Result<Vec<_>>>()?;
    PrivateKey::from_components(crypto::uint(n)?, crypto::uint(e)?, crypto::uint(d)?, primes)
        .map_err(|_| Error::BadData("private key"))
}

/// The bare private-key sum on one full-size block.
pub fn rsa_raw(key: &PrivateKey, block: &[u8]) -> Result<Vec<u8>> {
    let bad = |_| Error::BadData("block");
    let size = key.size();
    let m = crypto::uint(block)?;
    let s = rsa::hazmat::rsa_decrypt_and_check(key, Some(&mut getrandom::SysRng), &m).map_err(bad)?;
    let b = s.to_be_bytes();
    let mut out = vec![0u8; size.saturating_sub(b.len())];
    out.extend_from_slice(&b[b.len().saturating_sub(size)..]);
    Ok(out)
}

pub fn new_rsa(bits: usize) -> Result<PrivateKey> {
    PrivateKey::new(&mut getrandom::SysRng, bits).map_err(|e| Error::Other(format!("Couldn't make a key: {e}")))
}

fn make_identity(use_for: &str) -> Result<(String, String)> {
    let oops = |e: &dyn std::fmt::Display| Error::Other(format!("Couldn't make the practice card: {e}"));
    let key = new_rsa(2048)?;
    let der = key.to_pkcs8_der().map_err(|e| oops(&e))?;
    let pair = rcgen::KeyPair::try_from(der.as_bytes()).map_err(|e| oops(&e))?;
    let mut p = rcgen::CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, format!("Practice Person ({use_for})"));
    p.distinguished_name
        .push(rcgen::DnType::OrganizationName, "Practice card, not a real ID");
    let year = chrono::Datelike::year(&chrono::Utc::now());
    p.not_before = rcgen::date_time_ymd(year - 1, 1, 1);
    p.not_after = rcgen::date_time_ymd(year + 4, 12, 31);
    p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cert = p.self_signed(&pair).map_err(|e| oops(&e))?;
    Ok((B64.encode(der.as_bytes()), B64.encode(cert.der())))
}

pub struct VirtualCard {
    pub state: PracticeState,
    pub changed: bool,
    selected: Option<u16>,
    /// Who has proved themselves: USER, ADMIN or both.
    roles: u16,
    challenge: Vec<u8>,
    /// Key file and algorithm chosen for the next key command.
    chosen: Option<(u16, u8)>,
    agreed: Option<Vec<u8>>,
}

type Reply = std::result::Result<Vec<u8>, u16>;

const DONE: Reply = Ok(vec![]);

impl VirtualCard {
    pub fn new(state: PracticeState) -> Self {
        VirtualCard { state, changed: false, selected: None, roles: 0, challenge: vec![], chosen: None, agreed: None }
    }

    /// What pulling the card out does: every login is forgotten.
    pub fn reset(&mut self) {
        (self.roles, self.selected, self.chosen, self.agreed) = (0, None, None, None);
        self.challenge.clear();
    }

    fn file(&mut self, fid: u16) -> std::result::Result<&mut File, u16> {
        self.state.files.iter_mut().find(|f| f.fid == fid).ok_or(0x6A82)
    }

    /// The chosen file, if the current login may do `what` (0 read, 1 write, 2 use).
    fn open_file(&mut self, fid: Option<u16>, what: usize) -> std::result::Result<&mut File, u16> {
        let roles = self.roles;
        let f = self.file(fid.ok_or(0x6986u16)?)?;
        if f.access[what] == token::EVERYONE || f.access[what] & roles != 0 { Ok(f) } else { Err(0x6982) }
    }

    fn put(&mut self, file: File) {
        self.state.files.retain(|f| f.fid != file.fid);
        self.state.files.push(file);
        self.changed = true;
    }

    fn room(&self) -> usize {
        SPACE.saturating_sub(self.state.files.iter().map(|f| f.data.len() + 16).sum())
    }

    fn check(&mut self, block: &[u8]) -> Reply {
        if self.state.tries == 0 {
            return Err(0x6983);
        }
        self.changed = true;
        let mut right = [0u8; PIN_LEN];
        right[..self.state.pin.len()].copy_from_slice(self.state.pin.as_bytes());
        if block == right {
            self.roles |= USER;
            self.state.tries = TRIES;
            DONE
        } else {
            self.roles &= !USER;
            self.state.tries -= 1;
            Err(0x63C0 | self.state.tries as u16)
        }
    }

    fn set_pin(&mut self, block: &[u8]) -> Reply {
        let text = std::str::from_utf8(block).map_err(|_| 0x6A80u16)?;
        self.state.pin = text.trim_end_matches('\0').to_string();
        self.state.tries = TRIES;
        self.changed = true;
        DONE
    }

    fn admin(&mut self, response: &[u8]) -> Reply {
        if self.state.admin_tries == 0 {
            return Err(0x6983);
        }
        self.changed = true;
        let challenge = std::mem::take(&mut self.challenge);
        let key = B64.decode(&self.state.admin_key).map_err(|_| 0x6F00u16)?;
        if crypto::answer_challenge(&key, &challenge).is_ok_and(|r| r == response) {
            self.roles |= ADMIN;
            self.state.admin_tries = TRIES;
            DONE
        } else {
            self.state.admin_tries -= 1;
            Err(0x63C0 | self.state.admin_tries as u16)
        }
    }

    fn rsa_key(&mut self, fid: u16) -> std::result::Result<PrivateKey, u16> {
        let part = |d: &[u8], at: &mut usize| -> Option<Vec<u8>> {
            let len = u16::from_be_bytes([*d.get(*at)?, *d.get(*at + 1)?]) as usize;
            let v = d.get(*at + 2..*at + 2 + len)?.to_vec();
            *at += 2 + len;
            Some(v)
        };
        let private = self.open_file(Some(fid), 2)?.data.clone();
        let public = self.file(fid & !1)?.data.clone();
        let (mut a, mut b) = (5, 5);
        let mut read = || Some((part(&public, &mut a)?, part(&public, &mut a)?, part(&private, &mut b)?, part(&private, &mut b)?));
        let (n, e, _, d) = read().ok_or(0x6A88u16)?;
        rsa_key(&n, &e, &d, &[]).map_err(|_| 0x6A88)
    }

    fn ec_key(&mut self, fid: u16) -> std::result::Result<(Curve, Vec<u8>), u16> {
        let d = &self.open_file(Some(fid), 2)?.data;
        if d.len() > 300 {
            // Brought in from outside: the curve's numbers first, the secret last.
            let mut at = 5;
            let mut last = &[][..];
            while let Some(len) = d.get(at..at + 2) {
                let len = u16::from_be_bytes([len[0], len[1]]) as usize;
                last = d.get(at + 2..at + 2 + len).ok_or(0x6A88u16)?;
                at += 2 + len;
            }
            return Ok((Curve::P384, last.to_vec()));
        }
        let curve = Curve::ALL.into_iter().find(|c| c.bits() % 256 == d[0] as usize).ok_or(0x6A88u16)?;
        Ok((curve, d[1..].to_vec()))
    }

    /// Signing (`decrypting` false) or decrypting with the chosen key.
    fn key_command(&mut self, decrypting: bool, p2: u8, data: &[u8]) -> Reply {
        let (fid, algorithm) = self.chosen.ok_or(0x6985u16)?;
        if algorithm == 0x18 {
            let (curve, secret) = self.ec_key(fid)?;
            let sig = curve.sign(&secret, data).map_err(|_| 0x6A80u16)?;
            return Ok(ec::der_signature(&sig));
        }
        let key = self.rsa_key(fid)?;
        if algorithm == 0x02 && !decrypting {
            return key.sign(rsa::Pkcs1v15Sign::new_unprefixed(), data).map_err(|_| 0x6A80);
        }
        let mut block = data.to_vec();
        if block.len() == 255 {
            block.insert(0, p2);
        }
        if block.len() != 256 {
            return Err(0x6700);
        }
        rsa_raw(&key, &block).map_err(|_| 0x6A80)
    }

    fn make_key(&mut self, d: &[u8]) -> Reply {
        if self.roles == 0 {
            return Err(0x6982);
        }
        if d.len() < 19 {
            return Err(0x6700);
        }
        let w = |i: usize| u16::from_be_bytes([d[i], d[i + 1]]);
        let (public, private) = (w(1), w(3));
        let (pub_blob, key_blob) = match d[0] {
            2 | 3 => {
                let r = rsa_parts(&new_rsa(2048).map_err(|_| 0x6F00u16)?).map_err(|_| 0x6F00u16)?;
                let slot = token::place_of(public).1;
                let mut secret = vec![0, 3, 0, 0, 0];
                for part in [&r.n, &r.d] {
                    secret.extend(256u16.to_be_bytes());
                    secret.extend(vec![0; 256 - part.len()]);
                    secret.extend_from_slice(part);
                }
                (token::rsa_public_blob(&r.n, &r.e, slot, private), secret)
            }
            8 | 9 | 11 => {
                let curve = Curve::from_params(&d[19..]).ok_or(0x6A80u16)?;
                let (secret, point) = curve.generate().map_err(|_| 0x6F00u16)?;
                (token::ec_public_blob(curve, &point, private, d[11]), [vec![curve.bits() as u8], secret].concat())
            }
            _ => return Err(0x6A81),
        };
        self.put(File { fid: public, access: [w(5), w(7), w(9)], data: pub_blob, uses: Some(d[11]) });
        self.put(File { fid: private, access: [w(12), w(14), w(16)], data: key_blob, uses: Some(d[18]) });
        DONE
    }

    fn answer(&mut self, a: &[u8]) -> Reply {
        if a.len() < 4 {
            return Err(0x6700);
        }
        let (p1, p2) = (a[2], a[3]);
        let lc = if a.len() > 5 { a[4] as usize } else { 0 };
        let data = if lc == 0 { &[][..] } else { a.get(5..5 + lc).ok_or(0x6700u16)? };
        let le = match a.get(4).copied().unwrap_or(0) {
            0 => 256,
            n => n as usize,
        };
        let at = (p1 as usize) << 8 | p2 as usize;
        match (a[0], a[1], p1, p2) {
            // Logins last until a reset: the original selects the applet before
            // every step and goes on using the PIN it checked earlier.
            (0, 0xA4, 0x04, _) => DONE,
            (0, 0xA4, 0x00, _) if data.len() == 2 => {
                let fid = u16::from_be_bytes([data[0], data[1]]);
                let f = self.file(fid)?;
                let mut h = vec![data[0], data[1]];
                h.extend((f.data.len() as u16).to_be_bytes());
                f.access.iter().for_each(|w| h.extend(w.to_be_bytes()));
                self.selected = Some(fid);
                Ok(h)
            }
            (0, 0xB0, ..) => {
                let f = self.open_file(self.selected, 0)?;
                let end = (at + le).min(f.data.len());
                f.data.get(at..end).map(|d| d.to_vec()).ok_or(0x6B00)
            }
            (0, 0xD6, ..) => {
                let f = self.open_file(self.selected, 1)?;
                f.data.get_mut(at..at + data.len()).ok_or(0x6B00u16)?.copy_from_slice(data);
                self.changed = true;
                DONE
            }
            (0, 0xE0, 0, 0) if data.len() == 10 => {
                let w = |i: usize| u16::from_be_bytes([data[i], data[i + 1]]);
                if self.roles == 0 {
                    return Err(0x6982);
                }
                if self.file(w(0)).is_ok() {
                    return Err(0x6A89);
                }
                if w(2) as usize + 16 > self.room() {
                    return Err(0x6A84);
                }
                self.put(File { fid: w(0), access: [w(4), w(6), w(8)], data: vec![0; w(2) as usize], uses: None });
                DONE
            }
            (0, 0xE4, 0, 0) => {
                let fid = self.open_file(self.selected, 1)?.fid;
                self.state.files.retain(|f| f.fid != fid);
                self.selected = None;
                self.changed = true;
                DONE
            }
            (0, 0x20, 0, 0x80) if data.is_empty() => Err(if self.state.tries == 0 { 0x6983 } else { 0x63C0 | self.state.tries as u16 }),
            (0, 0x20, 0, 0x81) if data.is_empty() => {
                Err(if self.state.admin_tries == 0 { 0x6983 } else { 0x63C0 | self.state.admin_tries as u16 })
            }
            (0, 0x20, 0, 0x80) => self.check(data),
            (0, 0x24, 0, 0x80) if data.len() == PIN_LEN * 2 => {
                self.check(&data[..PIN_LEN])?;
                self.set_pin(&data[PIN_LEN..])
            }
            (0, ins @ 0x24, 1, 0x80) | (0, ins @ 0x2C, 2, 0x80) if data.len() == PIN_LEN => {
                // Whoever is logged in with a PIN may replace it; unlocking takes the admin.
                let allowed = if ins == 0x24 { USER | ADMIN } else { ADMIN };
                if self.roles & allowed == 0 {
                    return Err(0x6982);
                }
                self.set_pin(data)
            }
            (0, 0x84, 0, 0) => {
                let r = crypto::random(le).map_err(|_| 0x6F00u16)?;
                self.challenge = r.clone();
                Ok(r)
            }
            (0, 0x82, 0, 0x81) => self.admin(data),
            (0xB0, 0xD8, 1 | 2, 0x81) if matches!(data.len(), 24 | 32) => {
                if self.roles & ADMIN == 0 {
                    return Err(0x6982);
                }
                self.state.admin_key = B64.encode(data);
                self.changed = true;
                DONE
            }
            (0xB0, 0x22, 0, who) => {
                self.roles &= if who == 0 { 0 } else { !(who as u16) };
                DONE
            }
            (0xB0, 0xAA, 0, 0) => {
                let s = &self.state;
                Ok(Abilities::practice_report(self.room() as u16, !s.pin.is_empty(), s.tries, s.admin_tries, self.roles as u8))
            }
            (0xB0, 0x46, 0, 0) => self.make_key(data),
            (0, 0xCA, 1, 6) if self.state.older => Err(0x6A86),
            (0, 0xCA, 1, 6) if data.len() == 9 => {
                let f = self.file(u16::from_be_bytes([data[2], data[3]]))?;
                let exchange = f.data.get(2) == Some(&3);
                let usual = match (f.fid & 1 == 0, exchange) {
                    (true, true) => 0x11,
                    (true, false) => 0x10,
                    (false, true) => 6,
                    (false, false) => 4,
                };
                Ok(vec![f.uses.unwrap_or(usual)])
            }
            (0, 0x22, 0x41, 0xB6 | 0xA6) => match data {
                [0x80, 1, alg, 0x84, 2, hi, lo] => {
                    self.chosen = Some((u16::from_be_bytes([*hi, *lo]), *alg));
                    DONE
                }
                _ => Err(0x6A80),
            },
            (0, 0x2A, 0x9E, _) => self.key_command(false, p2, data),
            (0, 0x2A, 0x80, 0x9C) if self.chosen.is_some_and(|c| c.1 == 0x30) => {
                let (curve, secret) = self.ec_key(self.chosen.map_or(0, |c| c.0))?;
                self.agreed = Some(curve.agree(&secret, data).map_err(|_| 0x6A80u16)?);
                DONE
            }
            (0, 0x2A, 0x80, _) => self.key_command(true, p2, data),
            (0, 0xCA, 1, 8) => {
                let secret = self.agreed.clone().ok_or(0x6985u16)?;
                let hash = match data.get(1) {
                    Some(1) => crypto::Hash::Sha1,
                    Some(4) => crypto::Hash::Sha256,
                    Some(5) => crypto::Hash::Sha384,
                    _ => return Err(0x6A80),
                };
                let n = *data.get(3).ok_or(0x6A80u16)? as usize;
                let before = data.get(4..4 + n).ok_or(0x6A80u16)?;
                let after = data.get(6 + n..).ok_or(0x6A80u16)?;
                Ok(hash.digest(&[before, &secret, after].concat()))
            }
            (0, 0xCA, 1, 9) => {
                self.agreed = None;
                DONE
            }
            _ => Err(0x6D00),
        }
    }
}

impl Transport for VirtualCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let (mut out, sw) = match self.answer(apdu) {
            Ok(d) => (d, 0x9000u16),
            Err(sw) => (vec![], sw),
        };
        out.extend(sw.to_be_bytes());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::Curve;
    use crate::token::{PublicKey, READ_ALL_USER_WRITE};
    use crate::crypto::{Algorithm, Hash};

    #[test]
    fn whole_path_on_the_practice_card() {
        let mut v = VirtualCard::new(PracticeState::create().unwrap());
        let certs = CardEdge::open(&mut v).unwrap().certificates().unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].slot, KeySlot::Exchange);
        assert_eq!(certs[1].slot, KeySlot::Signature);

        let digest = Hash::Sha256.digest(b"hello");
        let info = crypto::digest_info(Hash::Sha256, &digest);
        for c in &certs {
            let key = c.key_fid.unwrap();
            v.reset();
            let mut card = CardEdge::open(&mut v).unwrap();
            // No signature without the PIN.
            assert_eq!(card.sign(key, SignInput::Pkcs1(&info)), Err(Error::Refused(0x6982)));
            card.verify_pin(START_PIN).unwrap();
            let sig = card.sign(key, SignInput::Pkcs1(&info)).unwrap();
            assert!(crypto::verify(&c.der, Algorithm::Pkcs1(Hash::Sha256), &digest, &sig).unwrap());
            assert!(!crypto::verify(&c.der, Algorithm::Pkcs1(Hash::Sha256), &[0; 32], &sig).unwrap());

            for h in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
                let d = h.digest(b"hello");
                let salt = crypto::random(h.len()).unwrap();
                let block = crypto::pss_encode(h, h, &d, &salt, 256).unwrap();
                let sig = card.sign(key, SignInput::Raw(&block)).unwrap();
                assert!(crypto::verify(&c.der, Algorithm::Pss(h), &d, &sig).unwrap());
            }
        }

        let mut card = CardEdge::open(&mut v).unwrap();
        card.change_role_pin(1, START_PIN.as_bytes(), b"567890").unwrap();
        assert_eq!(card.verify_pin(START_PIN), Err(Error::WrongPin(Some(2))));
        assert_eq!(card.pin_tries_left().unwrap(), Some(2));
        card.verify_pin("567890").unwrap();
        assert_eq!(card.pin_tries_left().unwrap(), Some(3));
        for _ in 0..3 {
            let _ = card.verify_pin("0000");
        }
        assert_eq!(card.verify_pin("567890"), Err(Error::PinBlocked));
        assert_eq!(card.pin_tries_left().unwrap(), Some(0));
    }

    #[test]
    fn files_keys_and_admin_on_the_practice_card() {
        let mut v = VirtualCard::new(PracticeState::create().unwrap());
        let mut c = CardEdge::open(&mut v).unwrap();
        let list = c.index().unwrap().unwrap();
        assert_eq!(list, [0x8004, 0x8005, 0x8007, 0x8018, 0x8019, 0x801B]);
        assert!(c.record(0x8007).unwrap().label.starts_with(b"Practice Person"));
        assert_eq!(c.record(0x8007).unwrap().id, c.record(0x8004).unwrap().id);
        assert_eq!(c.key_use(0x6005).unwrap(), 6);
        assert_eq!(c.key_use(0x6019).unwrap(), 4);
        let a = c.abilities().unwrap();
        assert_eq!((a.max_pin, a.user_pin_set, a.agreement), (8, true, true));
        assert_eq!((a.rsa, a.rsa_make), (vec![2048], vec![2048]));
        assert_eq!(a.ec, [256, 384, 521]);
        assert_eq!(a.ec_make, [256, 384, 521]);

        // Files: refused without the PIN, then added, grown and removed.
        assert_eq!(c.add_file("mscp", "note", 4, READ_ALL_USER_WRITE), Err(Error::Refused(0x6982)));
        c.verify_pin(START_PIN).unwrap();
        c.add_file("mscp", "note", 4, READ_ALL_USER_WRITE).unwrap();
        c.write_named("mscp", "note", &[7; 700]).unwrap();
        assert_eq!(c.read_named("mscp", "note").unwrap(), [7; 700]);
        assert_eq!(c.file_info("mscp", "note").unwrap().size, 700);
        c.remove_file("mscp", "note").unwrap();
        assert_eq!(c.read_named("mscp", "note"), Err(Error::Refused(0x6A82)));
        assert_eq!(c.random(300).unwrap().len(), 300);

        // A new RSA key signs and decrypts.
        let n = c.reserve_container(KeySlot::Exchange, 2048).unwrap();
        assert_eq!(n, 2);
        c.make_rsa(n, KeySlot::Exchange, 2048).unwrap();
        let PublicKey::Rsa { n: modulus, e } = c.public_key(0x6024).unwrap() else { panic!() };
        let public = rsa::PublicKey::new(crypto::uint(&modulus).unwrap(), crypto::uint(&e).unwrap()).unwrap();
        let secret = public.encrypt(&mut getrandom::SysRng, rsa::Pkcs1v15Encrypt, b"hi").unwrap();
        assert!(c.decrypt(0x6025, &secret).unwrap().ends_with(b"\0hi"));
        assert!(c.record(0x8024).unwrap().local);

        // Elliptic-curve keys sign and agree.
        for curve in Curve::ALL {
            let n = c.reserve_container(KeySlot::Signature, curve.bits() as u16).unwrap();
            c.make_ec(n, curve, true, true).unwrap();
            let fid = 0x4008 | (n as u16) << 4;
            let PublicKey::Ec { point, .. } = c.public_key(fid).unwrap() else { panic!() };
            let sig = c.sign_ec(fid | 1, &[9; 32], curve.size()).unwrap();
            assert!(curve.verify(&point, &[9; 32], &sig));
            let (mine, my_point) = curve.generate().unwrap();
            let shared = crypto::Hash::Sha256.digest(&curve.agree(&mine, &point).unwrap());
            assert_eq!(c.derive(fid | 1, &my_point, 4, &[], &[]).unwrap(), shared);
            assert!(c.delete_keys(n).unwrap());
            c.release_container(n).unwrap();
        }

        // A brought-in P-384 key works, and its PIN note is there.
        let (secret, point) = Curve::P384.generate().unwrap();
        c.import_ec(9, KeySlot::Exchange, &point, &secret, 3).unwrap();
        assert_eq!((c.key_pin(9).unwrap(), c.key_pin(0).unwrap()), (3, 1));
        c.set_key_pin(9, 1).unwrap();
        assert_eq!(c.key_pin(9).unwrap(), 1);
        let PublicKey::Ec { curve, point: read } = c.public_key(0x4094).unwrap() else { panic!() };
        assert_eq!((curve, &read), (Curve::P384, &point));
        let sig = c.sign_ec(0x4095, &[9; 48], 48).unwrap();
        assert!(curve.verify(&point, &[9; 48], &sig));
        assert!(c.import_ec(9, KeySlot::Exchange, &point, &[1; 48], 1).is_err());
        assert!(c.delete_keys(9).unwrap());
        assert_eq!(c.read_file(0x409F), Err(Error::Refused(0x6A82)));

        // Admin: a locked PIN comes back, the key can change, a wrong one is refused.
        v.reset();
        let mut c = CardEdge::open(&mut v).unwrap();
        for _ in 0..3 {
            let _ = c.verify_pin("9999");
        }
        assert_eq!(c.set_role_pin(1, b"4321"), Err(Error::Refused(0x6982)));
        c.admin_login(&ADMIN_KEY).unwrap();
        c.set_role_pin(1, b"4321").unwrap();
        c.verify_pin("4321").unwrap();
        c.set_admin_key(&[5; 24]).unwrap();
        c.log_out(0).unwrap();
        assert_eq!(c.admin_login(&ADMIN_KEY), Err(Error::WrongPin(Some(2))));
        c.prepare(&[5; 24]).unwrap();
        assert_eq!(c.index().unwrap().unwrap(), [0u16; 0]);
        assert_eq!(c.list("mscp").unwrap(), ["cmapfile"]);
        c.verify_pin("0000").unwrap();
    }

    #[test]
    fn a_card_saved_by_the_first_version_still_opens() {
        let (a, b) = (make_identity("A").unwrap(), make_identity("B").unwrap());
        let old = serde_json::json!({ "pin": "7777", "tries": 2, "signing_in": a, "documents": b });
        let s: PracticeState = serde_json::from_value(old).unwrap();
        assert!(s.is_old());
        let mut v = VirtualCard::new(s.upgraded().unwrap());
        let mut c = CardEdge::open(&mut v).unwrap();
        assert_eq!(c.pin_tries_left().unwrap(), Some(2));
        c.verify_pin("7777").unwrap();
        assert_eq!(c.certificates().unwrap().len(), 2);
    }
}

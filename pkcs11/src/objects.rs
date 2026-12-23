//! Certificates, keys and data as programs see them: lists of attributes.

use crate::state::Rv;
use bridge_core::card::{CardCert, KeySlot};
use bridge_core::crypto::Hash;
use bridge_core::ec::Curve;
use bridge_core::token::{self, DataEntry, PublicKey, Record, KIND_CERT, KIND_PRIVATE, KIND_PUBLIC};
use bridge_core::{CardEdge, CertInfo, Error};
use cryptoki_sys::*;
use std::collections::BTreeMap;

pub type Attrs = BTreeMap<CK_ATTRIBUTE_TYPE, Vec<u8>>;

/// Where an object lives.
#[derive(Clone, Debug, PartialEq)]
pub enum Home {
    /// In memory, until this session closes.
    Session(CK_SESSION_HANDLE),
    Data(u16),
    Cert { container: u8, slot: KeySlot },
    /// Half of a key pair; `file` is the number of the public half's file.
    Key { file: u16, container: u8, slot: KeySlot },
}

#[derive(Clone, Debug)]
pub struct Object {
    pub attrs: Attrs,
    pub home: Home,
}

pub fn num(n: CK_ULONG) -> Vec<u8> {
    n.to_ne_bytes().to_vec()
}

pub fn yes(b: bool) -> Vec<u8> {
    vec![b as u8]
}

/// Parts of private keys that never leave.
const SECRET_PARTS: [CK_ATTRIBUTE_TYPE; 7] = [
    CKA_VALUE,
    CKA_PRIVATE_EXPONENT,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_COEFFICIENT,
];

impl Object {
    pub fn flag(&self, t: CK_ATTRIBUTE_TYPE) -> bool {
        self.attrs.get(&t).is_some_and(|v| v == &[1])
    }

    pub fn bytes(&self, t: CK_ATTRIBUTE_TYPE) -> &[u8] {
        self.attrs.get(&t).map_or(&[], Vec::as_slice)
    }

    pub fn class(&self) -> CK_OBJECT_CLASS {
        get_num(&self.attrs, CKA_CLASS).ok().flatten().unwrap_or(CK_UNAVAILABLE_INFORMATION)
    }

    pub fn key_type(&self) -> CK_KEY_TYPE {
        get_num(&self.attrs, CKA_KEY_TYPE).ok().flatten().unwrap_or(CK_UNAVAILABLE_INFORMATION)
    }

    pub fn curve(&self) -> Option<Curve> {
        Curve::from_params(self.bytes(CKA_EC_PARAMS))
    }

    /// The bare curve point; programs see it wrapped in an octet string.
    pub fn point(&self) -> &[u8] {
        bare_point(self.bytes(CKA_EC_POINT))
    }

    /// The attribute exists but its value is not given out.
    pub fn hides(&self, t: CK_ATTRIBUTE_TYPE) -> bool {
        match self.class() {
            CKO_PRIVATE_KEY => {
                let on_card = self.home_is_card();
                let part = SECRET_PARTS.contains(&t) && (t == CKA_VALUE) == (self.key_type() == CKK_EC);
                part && (on_card || self.flag(CKA_SENSITIVE) || !self.flag(CKA_EXTRACTABLE))
            }
            CKO_SECRET_KEY => t == CKA_VALUE && (self.flag(CKA_SENSITIVE) || !self.flag(CKA_EXTRACTABLE)),
            _ => false,
        }
    }

    pub fn home_is_card(&self) -> bool {
        !matches!(self.home, Home::Session(_))
    }

    pub fn matches(&self, want: &Attrs) -> bool {
        want.iter().all(|(t, v)| !self.hides(*t) && self.attrs.get(t) == Some(v))
    }

    /// The number of this object's line in the card's own list.
    pub fn record(&self) -> Option<u16> {
        match self.home {
            Home::Cert { container, slot } => Some(0x8003 | (container as u16) << 4 | (slot as u16) << 2),
            Home::Key { file, container, slot } => {
                let base = if file >> 12 == 4 { 0x9000 } else { 0x8000 };
                let half = (self.class() == CKO_PRIVATE_KEY) as u16;
                Some(base | (container as u16) << 4 | (slot as u16) << 2 | half)
            }
            _ => None,
        }
    }

    /// The names of a data object in the form the card keeps them.
    pub fn data_entry(&self, fid: u16) -> DataEntry {
        DataEntry {
            private: self.flag(CKA_PRIVATE),
            modifiable: self.flag(CKA_MODIFIABLE),
            label: self.bytes(CKA_LABEL).to_vec(),
            application: self.bytes(CKA_APPLICATION).to_vec(),
            object_id: self.bytes(CKA_OBJECT_ID).to_vec(),
            fid,
        }
    }
}

pub fn bare_point(p: &[u8]) -> &[u8] {
    match p {
        [0x04, 0x81, n, rest @ ..] if rest.len() == *n as usize => rest,
        [0x04, n, rest @ ..] if rest.len() == *n as usize && rest.first() == Some(&4) => rest,
        _ => p,
    }
}

fn wrapped_point(p: &[u8]) -> Vec<u8> {
    let mut d = vec![0x04];
    if p.len() > 0x7F {
        d.push(0x81);
    }
    d.push(p.len() as u8);
    d.extend_from_slice(p);
    d
}

pub fn get_num(a: &Attrs, t: CK_ATTRIBUTE_TYPE) -> Rv<Option<CK_ULONG>> {
    let Some(v) = a.get(&t) else { return Ok(None) };
    let b = v.as_slice().try_into().map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
    Ok(Some(CK_ULONG::from_ne_bytes(b)))
}

pub fn get_flag(a: &Attrs, t: CK_ATTRIBUTE_TYPE) -> Rv<Option<bool>> {
    match a.get(&t).map(Vec::as_slice) {
        None => Ok(None),
        Some([b]) if *b <= 1 => Ok(Some(*b == 1)),
        Some(_) => Err(CKR_ATTRIBUTE_VALUE_INVALID),
    }
}

const FLAGS: [CK_ATTRIBUTE_TYPE; 21] = [
    CKA_TOKEN,
    CKA_PRIVATE,
    CKA_MODIFIABLE,
    CKA_TRUSTED,
    CKA_DERIVE,
    CKA_LOCAL,
    CKA_SENSITIVE,
    CKA_ENCRYPT,
    CKA_DECRYPT,
    CKA_SIGN,
    CKA_SIGN_RECOVER,
    CKA_VERIFY,
    CKA_VERIFY_RECOVER,
    CKA_WRAP,
    CKA_UNWRAP,
    CKA_EXTRACTABLE,
    CKA_WRAP_WITH_TRUSTED,
    CKA_ALWAYS_SENSITIVE,
    CKA_NEVER_EXTRACTABLE,
    CKA_ALWAYS_AUTHENTICATE,
    CKA_COPYABLE,
];
const NUMBERS: [CK_ATTRIBUTE_TYPE; 7] = [
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_CERTIFICATE_TYPE,
    CKA_CERTIFICATE_CATEGORY,
    CKA_JAVA_MIDP_SECURITY_DOMAIN,
    CKA_MODULUS_BITS,
    CKA_VALUE_LEN,
];

/// Yes/no and number attributes must have the right size.
pub fn check_sizes(a: &Attrs) -> Rv {
    for t in FLAGS {
        get_flag(a, t)?;
    }
    for t in NUMBERS {
        get_num(a, t)?;
    }
    Ok(())
}

// ---- what each kind of object always has ----

const EVERY_KEY: [CK_ATTRIBUTE_TYPE; 7] =
    [CKA_KEY_TYPE, CKA_ID, CKA_START_DATE, CKA_END_DATE, CKA_DERIVE, CKA_LOCAL, CKA_KEY_GEN_MECHANISM];

/// The attributes an object of this class and key type has, with values for
/// those nobody set.
fn defaults(class: CK_OBJECT_CLASS, kind: CK_KEY_TYPE) -> Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)> {
    let none = Vec::new;
    let mut d = vec![
        (CKA_CLASS, num(class)),
        (CKA_TOKEN, yes(false)),
        (CKA_PRIVATE, yes(class == CKO_PRIVATE_KEY)),
        (CKA_MODIFIABLE, yes(true)),
        (CKA_LABEL, none()),
        (CKA_VALUE_LEN, num(0)),
    ];
    match class {
        CKO_DATA => d.extend([(CKA_APPLICATION, none()), (CKA_OBJECT_ID, none()), (CKA_VALUE, none())]),
        CKO_CERTIFICATE => d.extend([
            (CKA_CERTIFICATE_TYPE, num(CKC_X_509)),
            (CKA_TRUSTED, yes(false)),
            (CKA_CERTIFICATE_CATEGORY, num(0)),
            (CKA_CHECK_VALUE, none()),
            (CKA_START_DATE, none()),
            (CKA_END_DATE, none()),
            (CKA_SUBJECT, none()),
            (CKA_ID, none()),
            (CKA_ISSUER, none()),
            (CKA_SERIAL_NUMBER, none()),
            (CKA_VALUE, none()),
            (CKA_URL, none()),
            (CKA_HASH_OF_SUBJECT_PUBLIC_KEY, none()),
            (CKA_HASH_OF_ISSUER_PUBLIC_KEY, none()),
            (CKA_JAVA_MIDP_SECURITY_DOMAIN, num(0)),
        ]),
        _ => {
            d.extend(EVERY_KEY.map(|t| (t, none())));
            d.extend([
                (CKA_KEY_TYPE, num(kind)),
                (CKA_DERIVE, yes(false)),
                (CKA_LOCAL, yes(false)),
                (CKA_KEY_GEN_MECHANISM, num(CK_UNAVAILABLE_INFORMATION)),
            ]);
        }
    }
    let secret_flags = |sensitive: bool| {
        [
            (CKA_SENSITIVE, yes(sensitive)),
            (CKA_EXTRACTABLE, yes(!sensitive)),
            (CKA_ALWAYS_SENSITIVE, yes(false)),
            (CKA_NEVER_EXTRACTABLE, yes(false)),
        ]
    };
    match class {
        CKO_PRIVATE_KEY => {
            d.extend(secret_flags(true));
            d.extend([
                (CKA_SUBJECT, none()),
                (CKA_DECRYPT, yes(true)),
                (CKA_SIGN, yes(true)),
                (CKA_SIGN_RECOVER, yes(false)),
                (CKA_UNWRAP, yes(false)),
                (CKA_WRAP_WITH_TRUSTED, yes(false)),
                (CKA_ALWAYS_AUTHENTICATE, yes(false)),
            ]);
            if kind == CKK_RSA {
                d.extend([(CKA_MODULUS, none()), (CKA_PUBLIC_EXPONENT, none())]);
                d.extend(SECRET_PARTS[1..].iter().map(|t| (*t, none())));
            } else {
                d.extend([(CKA_EC_PARAMS, none()), (CKA_VALUE, none())]);
            }
        }
        CKO_PUBLIC_KEY => {
            d.extend([
                (CKA_SUBJECT, none()),
                (CKA_ENCRYPT, yes(true)),
                (CKA_VERIFY, yes(true)),
                (CKA_VERIFY_RECOVER, yes(false)),
                (CKA_WRAP, yes(false)),
                (CKA_TRUSTED, yes(false)),
            ]);
            if kind == CKK_RSA {
                d.extend([(CKA_MODULUS, none()), (CKA_PUBLIC_EXPONENT, none()), (CKA_MODULUS_BITS, num(0))]);
            } else {
                d.extend([(CKA_EC_PARAMS, none()), (CKA_EC_POINT, none())]);
            }
        }
        CKO_SECRET_KEY => {
            d.extend(secret_flags(false));
            d.extend([
                (CKA_ENCRYPT, yes(true)),
                (CKA_DECRYPT, yes(true)),
                (CKA_SIGN, yes(false)),
                (CKA_VERIFY, yes(false)),
                (CKA_WRAP, yes(false)),
                (CKA_UNWRAP, yes(false)),
                (CKA_VALUE, none()),
            ]);
        }
        _ => {}
    }
    d
}

/// Fills in what the template left out; refuses attributes the kind doesn't have.
pub fn complete(template: Attrs, home: Home) -> Rv<Object> {
    check_sizes(&template)?;
    let class = get_num(&template, CKA_CLASS)?.ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let kind = get_num(&template, CKA_KEY_TYPE)?.unwrap_or(0);
    let mut attrs: Attrs = defaults(class, kind).into_iter().collect();
    for (t, v) in template {
        *attrs.get_mut(&t).ok_or(CKR_ATTRIBUTE_TYPE_INVALID)? = v;
    }
    let len = attrs.get(&CKA_VALUE).map_or(0, Vec::len);
    if class != CKO_PRIVATE_KEY {
        attrs.insert(CKA_VALUE_LEN, num(len as CK_ULONG));
    }
    if class == CKO_PUBLIC_KEY && kind == CKK_RSA {
        let bits = attrs.get(&CKA_MODULUS).map_or(0, |m| m.len() * 8);
        attrs.insert(CKA_MODULUS_BITS, num(bits as CK_ULONG));
    }
    if class == CKO_CERTIFICATE {
        fill_from_cert(&mut attrs);
    }
    Ok(Object { attrs, home })
}

/// Issuer, serial number and so on, taken from the certificate when missing.
fn fill_from_cert(a: &mut Attrs) {
    let der = a.get(&CKA_VALUE).cloned().unwrap_or_default();
    let c = CardCert { slot: KeySlot::Signature, der, key_fid: None, key_bits: 0 };
    let Ok(info) = CertInfo::read(&c) else { return };
    let print = Hash::Sha1.digest(&c.der);
    for (t, v) in [
        (CKA_SUBJECT, info.subject_der),
        (CKA_ISSUER, info.issuer_der),
        (CKA_SERIAL_NUMBER, info.serial_der),
        (CKA_CHECK_VALUE, print[..3].to_vec()),
    ] {
        if a.get(&t).is_none_or(Vec::is_empty) {
            a.insert(t, v);
        }
    }
}

// ---- reading objects from a card ----

fn fixed(pairs: impl IntoIterator<Item = (CK_ATTRIBUTE_TYPE, Vec<u8>)>, home: Home) -> Result<Object, Error> {
    let mut a: Attrs = pairs.into_iter().collect();
    a.insert(CKA_TOKEN, yes(true));
    complete(a, home).map_err(|_| Error::BadData("object"))
}

fn names(r: &Record) -> [(CK_ATTRIBUTE_TYPE, Vec<u8>); 3] {
    [(CKA_LABEL, r.label.clone()), (CKA_ID, r.id.clone()), (CKA_SUBJECT, r.subject.clone())]
}

fn cert_object(r: &Record, der: Vec<u8>, container: u8, slot: KeySlot) -> Result<Object, Error> {
    let more = [(CKA_CLASS, num(CKO_CERTIFICATE)), (CKA_VALUE, der)];
    fixed(names(r).into_iter().chain(more), Home::Cert { container, slot })
}

/// Both halves of a key pair. `uses` are the card's use bits, public then private.
fn key_objects(
    (public, private): (&Record, &Record),
    key: PublicKey,
    uses: (u8, u8),
    (file, container, slot): (u16, u8, KeySlot),
) -> Result<[Object; 2], Error> {
    let home = Home::Key { file, container, slot };
    let (kind, made_by, shared, point) = match key {
        PublicKey::Rsa { n, e } => {
            let n = n[n.iter().take_while(|b| **b == 0).count()..].to_vec();
            (CKK_RSA, CKM_RSA_PKCS_KEY_PAIR_GEN, vec![(CKA_MODULUS, n), (CKA_PUBLIC_EXPONENT, e)], None)
        }
        PublicKey::Ec { curve, point } => {
            (CKK_EC, CKM_EC_KEY_PAIR_GEN, vec![(CKA_EC_PARAMS, curve.params().to_vec())], Some(wrapped_point(&point)))
        }
    };
    let common = |r: &Record, class| {
        let made = if r.local { made_by } else { CK_UNAVAILABLE_INFORMATION };
        let own = [
            (CKA_CLASS, num(class)),
            (CKA_KEY_TYPE, num(kind)),
            (CKA_LOCAL, yes(r.local)),
            (CKA_KEY_GEN_MECHANISM, num(made)),
        ];
        names(r).into_iter().chain(own).chain(shared.clone()).collect::<Vec<_>>()
    };
    let has = |uses: u8, bit: u8| yes(uses & bit != 0);
    let mut a = common(public, CKO_PUBLIC_KEY);
    a.extend([(CKA_ENCRYPT, has(uses.0, 1)), (CKA_VERIFY, has(uses.0, 0x10)), (CKA_WRAP, has(uses.0, 0x20))]);
    a.extend(point.map(|p| (CKA_EC_POINT, p)));
    let mut b = common(private, CKO_PRIVATE_KEY);
    let out = uses.1 & 0x80 != 0;
    // With curves the "decrypt" bit means agreeing on a secret.
    let (decrypt, derive) = if kind == CKK_EC { (0, 2) } else { (2, 0) };
    b.extend([
        (CKA_DECRYPT, has(uses.1, decrypt)),
        (CKA_DERIVE, has(uses.1, derive)),
        (CKA_SIGN, has(uses.1, 4)),
        (CKA_SENSITIVE, yes(true)),
        (CKA_EXTRACTABLE, yes(out)),
        (CKA_ALWAYS_SENSITIVE, yes(private.local)),
        (CKA_NEVER_EXTRACTABLE, yes(private.local && !out)),
    ]);
    Ok([fixed(a, home.clone())?, fixed(b, home)?])
}

fn skip_refusals<T>(r: Result<T, Error>) -> Result<Option<T>, Error> {
    match r {
        Ok(v) => Ok(Some(v)),
        // One damaged object shouldn't hide the others.
        Err(Error::Refused(_) | Error::BadData(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Use bits of the public and private half when the card doesn't give them.
fn usual_uses(slot: KeySlot) -> (u8, u8) {
    if slot == KeySlot::Exchange { (0x11, 6) } else { (0x10, 4) }
}

/// The objects one line of the card's list stands for.
pub fn read_record(c: &mut CardEdge, fid: u16) -> Result<Vec<Object>, Error> {
    let (container, slot) = token::place_of(fid);
    let r = c.record(fid)?;
    match r.kind {
        KIND_CERT => {
            let der = c.certificate_at(r.object)?;
            Ok(vec![cert_object(&r, der, container, slot)?])
        }
        KIND_PUBLIC => {
            let key = c.public_key(r.object)?;
            // Older cards can't say what a key may be used for; like the original,
            // go by the kind of key then.
            let usual = usual_uses(slot);
            let uses = (
                skip_refusals(c.key_use(r.object))?.unwrap_or(usual.0),
                skip_refusals(c.key_use(r.object | 1))?.unwrap_or(usual.1),
            );
            let own = skip_refusals(c.record(fid | 1))?.filter(|p| p.kind == KIND_PRIVATE);
            let place = (r.object, container, slot);
            Ok(key_objects((&r, own.as_ref().unwrap_or(&r)), key, uses, place)?.into())
        }
        // Private halves come with their public ones.
        _ => Ok(vec![]),
    }
}

/// Everything on the card that can be seen without a PIN.
pub fn read_all(c: &mut CardEdge) -> Result<Vec<Object>, Error> {
    let mut all = Vec::new();
    match c.index()? {
        Some(list) => {
            for fid in list {
                all.extend(skip_refusals(read_record(c, fid))?.unwrap_or_default());
            }
        }
        // Cards prepared by other software carry no list: go by the certificates.
        None => {
            for (i, x) in skip_refusals(c.certificates())?.unwrap_or_default().into_iter().enumerate() {
                let Some(info) = skip_refusals(CertInfo::read(&x))? else { continue };
                let r = Record { label: info.purpose().into(), id: vec![i as u8 + 1], subject: info.subject_der, ..Default::default() };
                let container = x.key_fid.map_or(i as u8, |f| token::place_of(f).0);
                all.push(cert_object(&r, x.der.clone(), container, x.slot)?);
                let Some(file) = x.key_fid.map(|f| f & !1) else { continue };
                let Ok((n, e)) = bridge_core::crypto::public_parts(&x.der) else { continue };
                all.extend(key_objects((&r, &r), PublicKey::Rsa { n, e }, usual_uses(x.slot), (file, container, x.slot))?);
            }
        }
    }
    all.extend(read_data(c, false)?);
    Ok(all)
}

/// Data objects, either the open ones or those behind the PIN.
pub fn read_data(c: &mut CardEdge, private: bool) -> Result<Vec<Object>, Error> {
    let mut all = Vec::new();
    for e in skip_refusals(c.data_entries())?.unwrap_or_default() {
        if e.private != private {
            continue;
        }
        let Some(value) = skip_refusals(c.data_value(e.fid))? else { continue };
        let a = [
            (CKA_CLASS, num(CKO_DATA)),
            (CKA_PRIVATE, yes(e.private)),
            (CKA_MODIFIABLE, yes(e.modifiable)),
            (CKA_LABEL, e.label),
            (CKA_APPLICATION, e.application),
            (CKA_OBJECT_ID, e.object_id),
            (CKA_VALUE, value),
        ];
        all.push(fixed(a, Home::Data(e.fid))?);
    }
    Ok(all)
}

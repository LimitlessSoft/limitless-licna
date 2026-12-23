//! Making, changing and deleting objects and keys.

use crate::objects::{self, complete, get_flag, get_num, num, yes, Attrs, Home, Object};
use crate::ops::Mechanism;
use crate::state::{Login, Rv, State, Token};
use bridge_core::card::KeySlot;
use bridge_core::crypto;
use bridge_core::ec::Curve;
use bridge_core::store::Settings;
use bridge_core::token::{Record, RsaParts, KIND_CERT, KIND_PRIVATE, KIND_PUBLIC};
use bridge_core::{CardEdge, Error};
use cryptoki_sys::*;

const USUAL_EXPONENT: [u8; 3] = [1, 0, 1];

/// Who may create or change what, checked in the original's order.
fn may_change(writes: bool, t: &Token, private: bool, on_card: bool) -> Rv {
    if private && !t.is_user() {
        return Err(CKR_USER_NOT_LOGGED_IN);
    }
    if on_card && !writes {
        return Err(CKR_SESSION_READ_ONLY);
    }
    if on_card && !t.is_user() {
        return Err(CKR_USER_NOT_LOGGED_IN);
    }
    Ok(())
}

fn without_zeros(v: &[u8]) -> Vec<u8> {
    v[v.iter().take_while(|b| **b == 0).count()..].to_vec()
}

pub fn create(s: &mut State, h: CK_SESSION_HANDLE, template: Attrs) -> Rv<CK_OBJECT_HANDLE> {
    objects::check_sizes(&template)?;
    let class = get_num(&template, CKA_CLASS)?.ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let kind = match class {
        CKO_DATA => 0,
        CKO_CERTIFICATE => get_num(&template, CKA_CERTIFICATE_TYPE)?.ok_or(CKR_TEMPLATE_INCOMPLETE)?,
        CKO_PUBLIC_KEY | CKO_PRIVATE_KEY | CKO_SECRET_KEY => get_num(&template, CKA_KEY_TYPE)?.ok_or(CKR_TEMPLATE_INCOMPLETE)?,
        _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID),
    };
    let known = match class {
        CKO_CERTIFICATE => kind == CKC_X_509,
        CKO_PRIVATE_KEY => kind == CKK_RSA,
        CKO_PUBLIC_KEY => matches!(kind, CKK_RSA | CKK_EC),
        _ => true,
    };
    if !known {
        return Err(CKR_ATTRIBUTE_TYPE_INVALID);
    }
    let given = |t| template.get(&t).is_some_and(|v| !v.is_empty());
    let needed: &[CK_ATTRIBUTE_TYPE] = match (class, kind) {
        (CKO_CERTIFICATE | CKO_SECRET_KEY, _) => &[CKA_VALUE],
        (CKO_PUBLIC_KEY, CKK_RSA) => &[CKA_MODULUS, CKA_PUBLIC_EXPONENT],
        (CKO_PUBLIC_KEY, _) => &[CKA_EC_PARAMS, CKA_EC_POINT],
        (CKO_PRIVATE_KEY, _) => {
            &[CKA_MODULUS, CKA_PRIVATE_EXPONENT, CKA_PRIME_1, CKA_PRIME_2, CKA_EXPONENT_1, CKA_EXPONENT_2, CKA_COEFFICIENT]
        }
        _ => &[],
    };
    if !needed.iter().all(|t| given(*t)) {
        return Err(CKR_TEMPLATE_INCOMPLETE);
    }
    let mut template = template;
    // Numbers without leading zeros, so sizes and comparisons come out right.
    for t in needed.iter().filter(|_| kind == CKK_RSA && matches!(class, CKO_PUBLIC_KEY | CKO_PRIVATE_KEY)) {
        if let Some(v) = template.get_mut(t) {
            *v = without_zeros(v);
        }
    }
    if class == CKO_PRIVATE_KEY {
        template.entry(CKA_PUBLIC_EXPONENT).or_insert(USUAL_EXPONENT.to_vec());
    }
    let chose_exchange = get_flag(&template, CKA_DECRYPT)? == Some(true);
    let mut o = complete(template, Home::Session(h))?;
    let on_card = o.flag(CKA_TOKEN);
    let (slot, writes, t) = s.place(h)?;
    may_change(writes, t, o.flag(CKA_PRIVATE), on_card)?;
    if !on_card {
        return Ok(t.add(o));
    }
    match class {
        CKO_DATA => {
            let value = o.bytes(CKA_VALUE).to_vec();
            let too_long = [CKA_LABEL, CKA_APPLICATION, CKA_OBJECT_ID].iter().any(|t| o.bytes(*t).len() > 64);
            if value.is_empty() || value.len() >= 0x8000 || too_long {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID);
            }
            let fid = s.on_card(slot, |c| c.add_data(o.data_entry(0), &value))?;
            o.home = Home::Data(fid);
            Ok(s.token(slot)?.add(o))
        }
        CKO_CERTIFICATE => create_cert(s, slot, o),
        CKO_PRIVATE_KEY => {
            let part = |t| o.bytes(t).to_vec();
            let parts = RsaParts {
                n: part(CKA_MODULUS),
                e: part(CKA_PUBLIC_EXPONENT),
                d: part(CKA_PRIVATE_EXPONENT),
                p: part(CKA_PRIME_1),
                q: part(CKA_PRIME_2),
                dp: part(CKA_EXPONENT_1),
                dq: part(CKA_EXPONENT_2),
                qinv: part(CKA_COEFFICIENT),
            };
            let bits = parts.n.len() * 8;
            if !t.abilities.rsa.iter().any(|b| *b as usize == bits) {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID);
            }
            let slot_kind = if chose_exchange { KeySlot::Exchange } else { KeySlot::Signature };
            let pair = new_pair(s, slot, slot_kind, bits, &o.attrs, &o.attrs, |c, n| c.import_rsa(n, slot_kind, &parts))?;
            Ok(pair.1)
        }
        _ => Err(CKR_ATTRIBUTE_TYPE_INVALID),
    }
}

/// A certificate goes next to the private key that has the same ID.
fn create_cert(s: &mut State, slot: CK_SLOT_ID, mut o: Object) -> Rv<CK_OBJECT_HANDLE> {
    let id = o.bytes(CKA_ID).to_vec();
    if id.is_empty() {
        return Err(CKR_TEMPLATE_INCOMPLETE);
    }
    let der = o.bytes(CKA_VALUE).to_vec();
    if o.bytes(CKA_ISSUER).is_empty() || der.len() > 0x7000 || id.len() > 255 {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID);
    }
    let t = s.token(slot)?;
    let home = t.objects.values().find_map(|k| match k.home {
        Home::Key { container, slot, .. } if k.class() == CKO_PRIVATE_KEY && k.bytes(CKA_ID) == id => Some((container, slot)),
        _ => None,
    });
    let (container, kind) = home.ok_or(CKR_ATTRIBUTE_VALUE_INVALID)?;
    s.on_card(slot, |c| c.save_certificate(container, kind, &der, o.bytes(CKA_LABEL), &id, o.bytes(CKA_SUBJECT)))?;
    o.home = Home::Cert { container, slot: kind };
    let t = s.token(slot)?;
    // One certificate per key: the new one takes the old one's place.
    t.objects.retain(|_, x| x.home != o.home);
    Ok(t.add(o))
}

/// Reserves a place on the card, lets `fill` put a key there and names both halves.
fn new_pair(
    s: &mut State,
    slot: CK_SLOT_ID,
    kind: KeySlot,
    bits: usize,
    public: &Attrs,
    private: &Attrs,
    fill: impl FnOnce(&mut CardEdge, u8) -> Result<(), Error>,
) -> Rv<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE)> {
    let pair = s.on_card(slot, |c| {
        let n = c.reserve_container(kind, bits as u16)?;
        let done = fill(c, n).and_then(|()| name_pair(c, n, kind, public, private));
        if done.is_err() {
            // Leave no half-made key behind.
            let _ = c.delete_key(n, kind);
        }
        c.mark_changed()?;
        done
    })?;
    let t = s.token(slot)?;
    let (mut a, mut b) = (0, 0);
    for o in pair {
        let is_private = o.class() == CKO_PRIVATE_KEY;
        let h = t.add(o);
        *(if is_private { &mut b } else { &mut a }) = h;
    }
    if a == 0 || b == 0 { Err(CKR_DEVICE_ERROR) } else { Ok((a, b)) }
}

fn name_pair(c: &mut CardEdge, n: u8, kind: KeySlot, public: &Attrs, private: &Attrs) -> Result<Vec<Object>, Error> {
    let at = (n as u16) << 4 | (kind as u16) << 2;
    let list = c.index()?.unwrap_or_default();
    let base = if list.contains(&(0x9000 | at)) { 0x9000 | at } else { 0x8000 | at };
    for (half, names) in [(0, public), (1, private)] {
        let mut r = c.record(base | half)?;
        for (t, place) in [(CKA_LABEL, &mut r.label), (CKA_ID, &mut r.id), (CKA_SUBJECT, &mut r.subject)] {
            // The other half's name is better than none.
            let given = [names, public, private].into_iter().find_map(|a| a.get(&t).filter(|v| !v.is_empty()));
            if let Some(v) = given {
                *place = v.clone();
            }
        }
        c.save_record(base | half, &r)?;
    }
    objects::read_record(c, base)
}

pub fn change(s: &mut State, h: CK_SESSION_HANDLE, handle: CK_OBJECT_HANDLE, new: Attrs) -> Rv {
    objects::check_sizes(&new)?;
    let (slot, writes, t) = s.place(h)?;
    let o = t.object(handle)?;
    if !o.flag(CKA_MODIFIABLE) {
        return Err(CKR_ATTRIBUTE_READ_ONLY);
    }
    let on_card = o.home_is_card();
    if o.flag(CKA_PRIVATE) && !t.is_user() {
        return Err(CKR_USER_NOT_LOGGED_IN);
    }
    if on_card && !writes {
        return Err(CKR_SESSION_READ_ONLY);
    }
    const NAMES: [CK_ATTRIBUTE_TYPE; 3] = [CKA_LABEL, CKA_ID, CKA_SUBJECT];
    const DATA: [CK_ATTRIBUTE_TYPE; 4] = [CKA_LABEL, CKA_APPLICATION, CKA_OBJECT_ID, CKA_VALUE];
    const USES: [CK_ATTRIBUTE_TYPE; 7] = [CKA_ENCRYPT, CKA_VERIFY, CKA_WRAP, CKA_DERIVE, CKA_DECRYPT, CKA_SIGN, CKA_UNWRAP];
    let class = o.class();
    for (t, v) in &new {
        if !o.attrs.contains_key(t) {
            return Err(CKR_ATTRIBUTE_TYPE_INVALID);
        }
        let fine = match class {
            CKO_DATA => DATA.contains(t),
            _ => NAMES.contains(t) || !on_card && matches!(class, CKO_PUBLIC_KEY | CKO_SECRET_KEY) && USES.contains(t),
        };
        if !fine {
            return Err(CKR_ATTRIBUTE_READ_ONLY);
        }
        let most = if class == CKO_DATA { 64 } else { 255 };
        if on_card && *t != CKA_VALUE && v.len() > most {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID);
        }
    }
    let mut o = o.clone();
    o.attrs.extend(new);
    if class == CKO_DATA {
        let len = o.bytes(CKA_VALUE).len();
        if on_card && !(1..0x8000).contains(&len) {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID);
        }
        o.attrs.insert(CKA_VALUE_LEN, num(len as CK_ULONG));
    }
    if on_card {
        s.on_card(slot, |c| {
            if let Home::Data(fid) = o.home {
                return c.change_data(&o.data_entry(fid), o.bytes(CKA_VALUE));
            }
            let Some(fid) = o.record() else { return Ok(()) };
            let mut r = match c.record(fid) {
                Ok(r) => r,
                // No line of its own yet; start one.
                Err(Error::Refused(_)) => blank_record(c, &o, fid)?,
                Err(e) => return Err(e),
            };
            r.label = o.bytes(CKA_LABEL).to_vec();
            r.id = o.bytes(CKA_ID).to_vec();
            r.subject = o.bytes(CKA_SUBJECT).to_vec();
            c.save_record(fid, &r)?;
            c.mark_changed()
        })?;
    }
    s.token(slot)?.objects.insert(handle, o);
    Ok(())
}

fn blank_record(c: &mut CardEdge, o: &Object, fid: u16) -> Result<Record, Error> {
    let (kind, object) = match (&o.home, o.class()) {
        (Home::Key { file, .. }, CKO_PRIVATE_KEY) => (KIND_PRIVATE, file | 1),
        (Home::Key { file, .. }, _) => (KIND_PUBLIC, *file),
        // A certificate is always listed when the card has a list at all.
        _ => (KIND_CERT, c.record(fid)?.object),
    };
    Ok(Record { kind, object, local: o.flag(CKA_LOCAL), ..Default::default() })
}

pub fn destroy(s: &mut State, h: CK_SESSION_HANDLE, handle: CK_OBJECT_HANDLE) -> Rv {
    let (slot, writes, t) = s.place(h)?;
    let o = t.object(handle)?.clone();
    may_change(writes, t, o.flag(CKA_PRIVATE), o.home_is_card())?;
    if o.home_is_card() && !Settings::load().allow_deleting {
        return Err(CKR_TOKEN_WRITE_PROTECTED);
    }
    match o.home {
        Home::Session(_) => {}
        Home::Data(fid) => s.on_card(slot, |c| c.remove_data(fid))?,
        Home::Cert { container, slot: kind } => s.on_card(slot, |c| {
            c.delete_certificate(container, kind)?;
            c.mark_changed()
        })?,
        Home::Key { container, slot: kind, .. } => {
            if o.class() != CKO_PRIVATE_KEY {
                // The halves share one place on the card. Deleting the public half
                // must not quietly destroy the private one.
                return Err(CKR_ACTION_PROHIBITED);
            }
            s.on_card(slot, |c| c.delete_key(container, kind))?;
            s.token(slot)?.objects.retain(|_, x| x.home != o.home);
            return Ok(());
        }
    }
    s.token(slot)?.objects.remove(&handle);
    Ok(())
}

/// Mechanism, key type and fixed length of the temporary keys on offer.
const SECRET_KEYS: [(CK_MECHANISM_TYPE, CK_KEY_TYPE, usize); 7] = [
    (CKM_GENERIC_SECRET_KEY_GEN, CKK_GENERIC_SECRET, 0),
    (CKM_RC2_KEY_GEN, CKK_RC2, 0),
    (CKM_RC4_KEY_GEN, CKK_RC4, 0),
    (CKM_DES_KEY_GEN, CKK_DES, 8),
    (CKM_DES2_KEY_GEN, CKK_DES2, 16),
    (CKM_DES3_KEY_GEN, CKK_DES3, 24),
    (CKM_AES_KEY_GEN, CKK_AES, 0),
];

fn agree(template: &mut Attrs, t: CK_ATTRIBUTE_TYPE, value: CK_ULONG) -> Rv {
    match get_num(template, t)? {
        Some(v) if v != value => Err(CKR_TEMPLATE_INCONSISTENT),
        _ => {
            template.insert(t, num(value));
            Ok(())
        }
    }
}

pub fn secret_key(s: &mut State, h: CK_SESSION_HANDLE, m: &Mechanism, mut template: Attrs) -> Rv<CK_OBJECT_HANDLE> {
    let (_, kind, fixed) = *SECRET_KEYS.iter().find(|k| k.0 == m.kind).ok_or(CKR_MECHANISM_INVALID)?;
    objects::check_sizes(&template)?;
    agree(&mut template, CKA_CLASS, CKO_SECRET_KEY)?;
    agree(&mut template, CKA_KEY_TYPE, kind)?;
    let len = match (get_num(&template, CKA_VALUE_LEN)?, fixed) {
        (None, 0) => return Err(CKR_TEMPLATE_INCOMPLETE),
        (Some(n), 0) => n as usize,
        (Some(n), f) if n as usize != f => return Err(CKR_TEMPLATE_INCONSISTENT),
        (_, f) => f,
    };
    let fine = match kind {
        CKK_AES => matches!(len, 16 | 24 | 32),
        CKK_RC2 => (1..=128).contains(&len),
        _ => (1..=256).contains(&len),
    };
    if !fine || template.contains_key(&CKA_VALUE) {
        return Err(CKR_TEMPLATE_INCONSISTENT);
    }
    let mut value = crypto::random(len).map_err(crate::state::rv)?;
    if matches!(kind, CKK_DES | CKK_DES2 | CKK_DES3) {
        // DES keys keep an odd number of ones in every byte.
        value.iter_mut().for_each(|b| *b = *b & 0xFE | ((*b >> 1).count_ones() as u8 + 1) & 1);
    }
    template.insert(CKA_VALUE, value);
    let mut o = complete(template, Home::Session(h))?;
    o.attrs.insert(CKA_LOCAL, yes(true));
    o.attrs.insert(CKA_KEY_GEN_MECHANISM, num(m.kind));
    keep_in_session(s, h, o)
}

fn keep_in_session(s: &mut State, h: CK_SESSION_HANDLE, mut o: Object) -> Rv<CK_OBJECT_HANDLE> {
    let (_, writes, t) = s.place(h)?;
    let on_card = o.flag(CKA_TOKEN);
    may_change(writes, t, o.flag(CKA_PRIVATE), on_card)?;
    if on_card {
        // The card has no place for secret keys; the original refuses the same way.
        return Err(CKR_ATTRIBUTE_TYPE_INVALID);
    }
    let (hidden, stays) = (o.flag(CKA_SENSITIVE), !o.flag(CKA_EXTRACTABLE));
    o.attrs.insert(CKA_ALWAYS_SENSITIVE, yes(hidden));
    o.attrs.insert(CKA_NEVER_EXTRACTABLE, yes(stays));
    Ok(t.add(o))
}

pub fn key_pair(
    s: &mut State,
    h: CK_SESSION_HANDLE,
    m: &Mechanism,
    mut public: Attrs,
    mut private: Attrs,
) -> Rv<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE)> {
    let kind = match m.kind {
        CKM_RSA_PKCS_KEY_PAIR_GEN => CKK_RSA,
        CKM_EC_KEY_PAIR_GEN => CKK_EC,
        _ => return Err(CKR_MECHANISM_INVALID),
    };
    for (a, class) in [(&mut public, CKO_PUBLIC_KEY), (&mut private, CKO_PRIVATE_KEY)] {
        objects::check_sizes(a)?;
        agree(a, CKA_CLASS, class)?;
        agree(a, CKA_KEY_TYPE, kind)?;
        // Keys are always made on the card, never as temporary ones.
        if get_flag(a, CKA_TOKEN)? == Some(false) && class == CKO_PRIVATE_KEY {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
    }
    let (slot, writes, t) = s.place(h)?;
    if !matches!(t.login, Login::User(_)) {
        return Err(CKR_USER_NOT_LOGGED_IN);
    }
    if !writes {
        return Err(CKR_SESSION_READ_ONLY);
    }
    if kind == CKK_RSA {
        let bits = get_num(&public, CKA_MODULUS_BITS)?.ok_or(CKR_TEMPLATE_INCOMPLETE)? as usize;
        let exponent = public.get(&CKA_PUBLIC_EXPONENT).map(|e| without_zeros(e));
        // The card picks the exponent itself, always 65537.
        if exponent.is_some_and(|e| e != USUAL_EXPONENT) || !t.abilities.rsa_make.iter().any(|b| *b as usize == bits) {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
        let place = if get_flag(&private, CKA_DECRYPT)? == Some(true) { KeySlot::Exchange } else { KeySlot::Signature };
        return new_pair(s, slot, place, bits, &public, &private, |c, n| c.make_rsa(n, place, bits as u16));
    }
    let params = public.get(&CKA_EC_PARAMS).ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let curve = Curve::from_params(params).ok_or(CKR_TEMPLATE_INCONSISTENT)?;
    if !t.abilities.ec_make.iter().any(|b| *b as usize == curve.bits()) {
        return Err(CKR_TEMPLATE_INCONSISTENT);
    }
    let sign = get_flag(&private, CKA_SIGN)?.unwrap_or(true);
    let derive = get_flag(&private, CKA_DERIVE)?.unwrap_or(false);
    new_pair(s, slot, KeySlot::Signature, curve.bits(), &public, &private, |c, n| c.make_ec(n, curve, sign, derive))
}

/// The parameter of an agreement: how to digest the secret, and the other side's point.
pub struct Agreement {
    pub digest: CK_ULONG,
    pub point: Vec<u8>,
}

/// Agrees on a secret. Like the original, the card returns the plain digest of
/// it, without the counter some other modules add.
pub fn derive(s: &mut State, h: CK_SESSION_HANDLE, a: &Agreement, base: CK_OBJECT_HANDLE, mut template: Attrs) -> Rv<CK_OBJECT_HANDLE> {
    let (slot, _, t) = s.place(h)?;
    let key = t.object(base)?.clone();
    let Home::Key { file, .. } = key.home else { return Err(CKR_KEY_TYPE_INCONSISTENT) };
    if key.class() != CKO_PRIVATE_KEY || key.key_type() != CKK_EC {
        return Err(CKR_KEY_TYPE_INCONSISTENT);
    }
    if !key.flag(CKA_DERIVE) {
        return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
    }
    if !t.abilities.agreement {
        return Err(CKR_MECHANISM_INVALID);
    }
    objects::check_sizes(&template)?;
    for (t, v) in [(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_GENERIC_SECRET)] {
        if get_num(&template, t)?.is_none() {
            return Err(CKR_TEMPLATE_INCOMPLETE);
        }
        agree(&mut template, t, v)?;
    }
    let hash = match a.digest {
        2 => 1,
        0x8000_0101 => 4,
        0x8000_0102 => 5,
        _ => return Err(CKR_TEMPLATE_INCONSISTENT),
    };
    let point = objects::bare_point(&a.point).to_vec();
    if point.is_empty() {
        return Err(CKR_TEMPLATE_INCONSISTENT);
    }
    let value = s.on_card(slot, |c| c.derive(file | 1, &point, hash, &[], &[]))?;
    template.insert(CKA_VALUE, value);
    let o = complete(template, Home::Session(h))?;
    keep_in_session(s, h, o)
}

//! Keys: making, bringing in, deleting, signing, decrypting and agreeing.
//! Windows writes RSA numbers lowest byte first; the card wants the highest first.

use crate::abi::*;
use crate::files::may_delete;
use crate::pins::pin_number;
use crate::*;
use bridge_core::card::{key_fid, KeySlot};
use bridge_core::ec::Curve;
use bridge_core::token::{PublicKey, RsaParts};
use bridge_core::{CardEdge, SignInput};

const SIZE_ONLY: D = 0x2000_0000;
const DECRYPT_KEY: D = 1;

fn back(d: &[u8]) -> Vec<u8> {
    d.iter().rev().copied().collect()
}

/// Windows' key kinds: 1 and 2 are RSA, 3 to 5 sign and 6 to 8 agree with
/// P-256, P-384 and P-521.
fn slot_of(kind: D) -> KeySlot {
    if matches!(kind, 1 | 6..=8) { KeySlot::Exchange } else { KeySlot::Signature }
}

fn is_rsa(kind: D) -> bool {
    kind <= 2
}

fn ec_fid(container: u8, slot: KeySlot) -> u16 {
    key_fid(container as u16, slot) & 0x0FFF | 0x4000
}

/// The public half in a container, or nothing when there is no such key.
fn public(c: &mut CardEdge, private_fid: u16) -> Rv<Option<PublicKey>> {
    match c.public_key(private_fid & !1) {
        Ok(k) => Ok(Some(k)),
        Err(Error::Refused(0x6A82)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn rsa_len(c: &mut CardEdge, container: u8, kind: D) -> Rv<(u16, usize)> {
    let fid = key_fid(container as u16, slot_of(kind));
    match public(c, fid)? {
        Some(PublicKey::Rsa { n, .. }) => Ok((fid, n.len())),
        _ => Err(NO_CONTAINER),
    }
}

/// A public key in the form Windows reads.
fn exported(k: &PublicKey, slot: KeySlot) -> Vec<u8> {
    let exchange = slot == KeySlot::Exchange;
    match k {
        PublicKey::Rsa { n, e } => {
            let e = e.iter().fold(0, |v: D, b| v << 8 | *b as D);
            let mut d = vec![6, 2, 0, 0];
            d.extend(words(&[if exchange { 0xA400 } else { 0x2400 }]));
            d.extend(b"RSA1");
            d.extend(words(&[n.len() as D * 8, e]));
            d.extend(back(n));
            d
        }
        PublicKey::Ec { curve, point } => {
            let number = match curve {
                Curve::P256 => b'1',
                Curve::P384 => b'3',
                Curve::P521 => b'5',
            };
            let mut d = vec![b'E', b'C', if exchange { b'K' } else { b'S' }, number];
            d.extend(words(&[curve.size() as D]));
            d.extend(&point[1..]);
            d
        }
    }
}

/// Reads an RSA key pair as Windows sends it: a header, then the numbers.
unsafe fn rsa_key(p: *const u8) -> Rv<RsaParts> {
    let head = bytes(p, 20)?;
    let bits = word(head, 12)?;
    if head[0] != 7 || head[8..12] != *b"RSA2" || !matches!(bits, 1024 | 2048 | 3072 | 4096) {
        return Err(BAD_PARAMETER);
    }
    let len = bits as usize / 8;
    let mut rest = bytes(p.add(20), bits / 16 * 9)?;
    let mut part = |n: usize| {
        let (a, b) = rest.split_at(n);
        rest = b;
        back(a)
    };
    let e = head[16..20].iter().rev().copied().skip_while(|b| *b == 0).collect();
    let (n, half) = (part(len), len / 2);
    Ok(RsaParts { n, e, p: part(half), q: part(half), dp: part(half), dq: part(half), qinv: part(half), d: part(len) })
}

unsafe fn create(call: &Call, index: u8, how: D, kind: D, bits: D, data: Bytes, pin: u8) -> Rv {
    const MAKE: D = 1;
    const BRING_IN: D = 2;
    if !matches!(how, MAKE | BRING_IN) || how == BRING_IN && data.is_null() || !(1..=8).contains(&kind) {
        return Err(BAD_PARAMETER);
    }
    if !matches!(kind, 1 | 2 | 4 | 7) {
        return Err(UNSUPPORTED);
    }
    let slot = slot_of(kind);
    call.card(|c| {
        if c.abilities()?.logged_in & 1 == 0 {
            return Err(NOT_LOGGED_IN);
        }
        match (how == MAKE, is_rsa(kind)) {
            (true, true) => c.make_rsa_for(index, slot, u16::try_from(bits).map_err(|_| UNSUPPORTED)?, pin)?,
            (true, false) => {
                let (public_use, use_) = if slot == KeySlot::Exchange { (0x11, 6) } else { (0x10, 4) };
                c.make_ec_for(index, slot, Curve::P384, public_use, use_, pin)?
            }
            (false, true) => {
                let mut k = rsa_key(data)?;
                let r = c.import_rsa_for(index, slot, &k, pin);
                for secret in [&mut k.d, &mut k.p, &mut k.q, &mut k.dp, &mut k.dq, &mut k.qinv] {
                    zeroize::Zeroize::zeroize(secret);
                }
                r?
            }
            (false, false) => {
                let len = word(bytes(data, 8)?, 4)? as usize;
                if len != Curve::P384.size() {
                    return Err(UNSUPPORTED);
                }
                let numbers = bytes(data.add(8), len as D * 3)?;
                let point = [&[4], &numbers[..len * 2]].concat();
                c.import_ec(index, slot, &point, &numbers[len * 2..], pin)?
            }
        }
        Ok(())
    })
}

/// A key guarded by another PIN than the user's needs that PIN first.
fn check_guard(c: &mut CardEdge, container: u8) -> Rv {
    let pin = c.key_pin(container)?;
    if pin == 1 || (2..=7).contains(&pin) && c.abilities()?.logged_in >> (pin - 1) & 1 != 0 {
        return Ok(());
    }
    Err(NOT_LOGGED_IN)
}

/// Extra bytes for a derived key can hold a description of the key's purpose.
/// The original leaves out the settings of the cipher named in it.
fn without_settings(d: &[u8]) -> Rv<Vec<u8>> {
    if d.len() < 3 || d[0] != 0x30 || d[1] as usize != d.len() - 2 {
        return Ok(d.to_vec());
    }
    let (Some(0x30), Some(inner), Some(6), Some(name)) = (d.get(2), d.get(3), d.get(4), d.get(5)) else {
        return Err(UNEXPECTED);
    };
    let start = 6 + *name as usize;
    let settings = (*inner as usize).checked_sub(2 + *name as usize).ok_or(UNEXPECTED)?;
    let tail = d.get(start + settings..).ok_or(UNEXPECTED)?;
    let mut out = [&d[..start], tail].concat();
    out[1] -= settings as u8;
    out[3] -= settings as u8;
    Ok(out)
}

windows! {
    query_capabilities(_call, out: *mut Capabilities) {
        if out.is_null() {
            return Err(BAD_PARAMETER);
        }
        version_in((*out).version, &[0, 1])?;
        (*out).compresses_certificates = 0;
        (*out).makes_keys = 1;
        Ok(())
    }

    query_key_sizes(call, kind: D, flags: D, out: *mut KeySizes) {
        if flags != 0 || out.is_null() || !(1..=8).contains(&kind) {
            return Err(BAD_PARAMETER);
        }
        if !matches!(kind, 1 | 2 | 4 | 7) {
            return Err(UNSUPPORTED);
        }
        version_in((*out).version, &[0, 1])?;
        let a = call.card(|c| Ok(c.abilities()?))?;
        let (least, most, step) = if is_rsa(kind) {
            let least = if a.rsa.contains(&1024) { 1024 } else { 2048 };
            let most = if a.rsa.contains(&2048) { 2048 } else { 1024 };
            (least, most, D::wrapping_sub(most, least))
        } else if a.ec.contains(&384) && a.ec_make.contains(&384) {
            (384, 384, 1)
        } else {
            return Err(UNSUPPORTED);
        };
        (*out).least = least;
        (*out).usual = least;
        (*out).most = most;
        (*out).step = step;
        Ok(())
    }

    create_container(call, index: u8, how: D, kind: D, bits: D, data: Bytes) {
        create(&call, index, how, kind, bits, data, 1)
    }

    create_container_ex(call, index: u8, how: D, kind: D, bits: D, data: Bytes, pin: D) {
        create(&call, index, how, kind, bits, data, pin_number(pin)?)
    }

    delete_container(call, index: u8, flags: D) {
        if flags != 0 {
            return Err(BAD_PARAMETER);
        }
        may_delete()?;
        call.card(|c| {
            c.delete_keys(index)?;
            Ok(())
        })
    }

    get_container_info(call, index: u8, flags: D, out: *mut ContainerInfo) {
        if flags != 0 || out.is_null() {
            return Err(BAD_PARAMETER);
        }
        version_in((*out).version, &[0, 1])?;
        let [kx, sig] = call.card(|c| {
            let two = call.is_two_keys(c)?;
            let container = call.container(c, index)?;
            let mut find = |slot, only: u8| -> Rv<Vec<u8>> {
                if two && index != only {
                    return Ok(vec![]);
                }
                let k = match public(c, key_fid(container as u16, slot))? {
                    None => public(c, ec_fid(container, slot))?,
                    k => k,
                };
                Ok(k.map_or(vec![], |k| exported(&k, slot)))
            };
            Ok([find(KeySlot::Exchange, 0)?, find(KeySlot::Signature, 1)?])
        })?;
        if kx.is_empty() && sig.is_empty() {
            return Err(NO_CONTAINER);
        }
        let give = |d: &[u8]| if d.is_empty() { Ok(null_mut()) } else { call.give(d) };
        (*out).kx = give(&kx)?;
        (*out).kx_len = kx.len() as D;
        (*out).sig = give(&sig)?;
        (*out).sig_len = sig.len() as D;
        Ok(())
    }

    sign_data(call, info: *mut SigningInfo) {
        if info.is_null() {
            return Err(BAD_PARAMETER);
        }
        let i = &mut *info;
        let hash_ok = i.hash == 0 || i.hash & 0xE000 == 0x8000;
        if !(1..=8).contains(&i.key_spec) || i.flags & 0x9FFF_FFFE != 0 || !hash_ok || i.data.is_null() {
            return Err(BAD_PARAMETER);
        }
        version_in(i.version, &[0, 1, 2])?;
        let (kind, index) = (i.key_spec, i.container);
        let slot = slot_of(kind);
        if is_rsa(kind) {
            let (container, fid, len) = call.card(|c| {
                let container = call.container(c, index)?;
                let (fid, len) = rsa_len(c, container, kind)?;
                Ok((container, fid, len))
            })?;
            if i.flags & SIZE_ONLY != 0 {
                i.signed_len = len as D;
                return Ok(());
            }
            // Windows adds the filling around the digest itself.
            let pad = (*call.data).pad.ok_or(BAD_PARAMETER)?;
            let (mut block, mut block_len) = (null_mut(), 0);
            let r = pad(info, len as D, &mut block_len, &mut block);
            if r != 0 {
                return Err(Code(r));
            }
            let block = back(&call.take(block, block_len)?);
            if block.len() != len {
                return Err(UNEXPECTED);
            }
            let sig = call.card(|c| {
                check_guard(c, container)?;
                Ok(c.sign(fid, SignInput::Raw(&block))?)
            })?;
            (*info).signed = call.give(&back(&sig))?;
            (*info).signed_len = sig.len() as D;
            return Ok(());
        }
        let digest = bytes(i.data, i.data_len)?;
        let sig = call.card(|c| {
            let container = call.container(c, index)?;
            let fid = ec_fid(container, slot);
            let Some(PublicKey::Ec { curve, .. }) = public(c, fid)? else { return Err(NO_CONTAINER) };
            if i.flags & SIZE_ONLY != 0 {
                return Ok(Err(curve.size() * 2));
            }
            check_guard(c, container)?;
            Ok(Ok(c.sign_ec(fid, &digest[..digest.len().min(curve.size())], curve.size())?))
        })?;
        match sig {
            Ok(sig) => {
                i.signed = call.give(&sig)?;
                i.signed_len = sig.len() as D;
            }
            Err(size) => i.signed_len = size as D,
        }
        Ok(())
    }

    rsa_decrypt(call, info: *mut DecryptInfo) {
        if info.is_null() || (*info).data.is_null() || (*info).key_spec != DECRYPT_KEY {
            return Err(BAD_PARAMETER);
        }
        let newest = call.version() == 7;
        version_in((*info).version, if newest { &[2] } else { &[0, 1] })?;
        let room = std::slice::from_raw_parts_mut((*info).data, (*info).data_len as usize);
        let index = (*info).container;
        let mut plain = call.card(|c| {
            let container = call.container(c, index)?;
            let (fid, len) = rsa_len(c, container, DECRYPT_KEY)?;
            if room.len() < len {
                return Err(SHORT_DATA);
            }
            check_guard(c, container)?;
            Ok(back(&c.decrypt(fid, &back(&room[..len]))?))
        })?;
        if newest {
            // Windows takes the filling off itself.
            let unpad = (*call.data).unpad.ok_or(BAD_PARAMETER)?;
            let mut shown = DecryptInfo {
                version: (*info).version,
                container: index,
                key_spec: DECRYPT_KEY,
                data: plain.as_mut_ptr(),
                data_len: plain.len() as D,
                padding: (*info).padding,
                padding_kind: (*info).padding_kind,
            };
            let (mut out, mut out_len) = (null_mut(), 0);
            if unpad(&mut shown, &mut out_len, &mut out) != 0 {
                return Err(UNEXPECTED);
            }
            plain = call.take(out, out_len)?;
        }
        room.get_mut(..plain.len()).ok_or(SHORT_DATA)?.copy_from_slice(&plain);
        (*info).data_len = plain.len() as D;
        zeroize::Zeroize::zeroize(&mut plain);
        Ok(())
    }

    construct_agreement(call, info: *mut AgreementInfo) {
        if info.is_null() || (*info).key.is_null() {
            return Err(BAD_PARAMETER);
        }
        version_in((*info).version, &[2])?;
        // The other side's public key: a header of eight bytes, then the point.
        let key = bytes((*info).key, (*info).key_len)?;
        let point = [&[4], key.get(8..).ok_or(BAD_PARAMETER)?].concat();
        let fid = ec_fid((*info).container, KeySlot::Exchange);
        call.card(|c| Ok(c.agree(fid, &point)?))?;
        // The card keeps one secret at a time.
        (*info).agreement = 0;
        Ok(())
    }

    derive_key(call, info: *mut DeriveInfo) {
        if info.is_null() || (*info).flags & 0xDEFF_FFFE != 0 {
            return Err(BAD_PARAMETER);
        }
        let i = &mut *info;
        let function = wide(i.function)?;
        if !["HASH", "HMAC", "TLS_PRF", "SP800_56A_CONCAT"].contains(&function.as_str())
            || !i.algorithm.is_null() && !["3DES_112", "3DES", "AES"].contains(&wide(i.algorithm)?.as_str())
        {
            return Err(BAD_PARAMETER);
        }
        version_in(i.version, &[0, 1, 2])?;
        if function != "HASH" || i.flags & 0x0100_0001 != 0 {
            return Err(UNSUPPORTED);
        }
        // Without a wish the digest is SHA-1.
        let (mut hash, mut before, mut after) = (1, vec![], vec![]);
        if !i.parameters.is_null() {
            let list = &*i.parameters;
            for n in 0..list.count as usize {
                if list.list.is_null() {
                    return Err(BAD_PARAMETER);
                }
                let p = &*list.list.add(n);
                match p.kind {
                    0 => {
                        hash = match wide(p.data.cast())?.as_str() {
                            "SHA1" => 1,
                            "SHA256" => 4,
                            "SHA384" => 5,
                            _ => return Err(UNSUPPORTED),
                        }
                    }
                    1 => before.extend_from_slice(bytes(p.data.cast(), p.len)?),
                    2 => after.extend(without_settings(bytes(p.data.cast(), p.len)?)?),
                    _ => {}
                }
            }
        }
        let key = call.card(|c| Ok(c.derived(hash, &before, &after)?))?;
        if i.flags & SIZE_ONLY == 0 {
            i.key = call.give(&key)?;
        }
        i.key_len = key.len() as D;
        Ok(())
    }

    destroy_agreement(call, agreement: u8, flags: D) {
        if agreement != 0 || flags != 0 {
            return Err(BAD_PARAMETER);
        }
        call.card(|c| Ok(c.forget_agreement()?))
    }
}

//! The standard programming interface for smart cards (PKCS#11 2.20), with the
//! same functions, answers and error codes as the original middleware's library.
//! This file only deals with the callers' memory; the work is in the modules.
#![allow(non_snake_case, clippy::missing_safety_doc, clippy::too_many_arguments)]

mod make;
mod objects;
mod ops;
mod state;
#[cfg(test)]
mod tests;

use bridge_core::crypto::Hash;
use cryptoki_sys::*;
use objects::Attrs;
use ops::{CipherOp, Mechanism, SignOp, DIGESTS, EC, PSS, RSA};
use state::{Rv, State};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, MutexGuard};

/// The state belongs to the process that made it: after a fork the child must
/// start over, or parent and child would share one login.
static STATE: Mutex<Option<(u32, State)>> = Mutex::new(None);

fn lock() -> MutexGuard<'static, Option<(u32, State)>> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Turns the result into a code. A panic must never cross into the caller.
fn guard(f: impl FnOnce() -> Rv) -> CK_RV {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Err(CKR_GENERAL_ERROR)).err().unwrap_or(CKR_OK)
}

fn with(f: impl FnOnce(&mut State) -> Rv) -> Rv {
    match lock().as_mut() {
        Some((pid, s)) if *pid == std::process::id() => f(s),
        _ => Err(CKR_CRYPTOKI_NOT_INITIALIZED),
    }
}

// ---- the callers' memory ----

unsafe fn put<T>(to: *mut T, value: T) {
    to.write_unaligned(value)
}

unsafe fn bytes<'a>(p: *const u8, len: CK_ULONG) -> Rv<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() || len as usize > isize::MAX as usize {
        return Err(CKR_ARGUMENTS_BAD);
    }
    Ok(std::slice::from_raw_parts(p, len as usize))
}

/// Data to work on: the original refuses an empty piece.
unsafe fn input<'a>(p: *const u8, len: CK_ULONG) -> Rv<&'a [u8]> {
    if p.is_null() || len == 0 { Err(CKR_ARGUMENTS_BAD) } else { bytes(p, len) }
}

/// Tells the size and says whether `need` items may really be written.
/// A null buffer only asks for the size.
unsafe fn room<T>(out: *mut T, len: *mut CK_ULONG, need: usize) -> Rv<bool> {
    let have = len.read_unaligned() as usize;
    len.write_unaligned(need as CK_ULONG);
    if out.is_null() {
        Ok(false)
    } else if have < need {
        Err(CKR_BUFFER_TOO_SMALL)
    } else {
        Ok(true)
    }
}

unsafe fn fill<T: Copy>(out: *mut T, items: &[T]) {
    for (i, x) in items.iter().enumerate() {
        out.add(i).write_unaligned(*x);
    }
}

unsafe fn give<T: Copy>(out: *mut T, len: *mut CK_ULONG, items: &[T]) -> Rv<bool> {
    let write = room(out, len, items.len())?;
    if write {
        fill(out, items);
    }
    Ok(write)
}

unsafe fn template(list: *const CK_ATTRIBUTE, n: CK_ULONG) -> Rv<Attrs> {
    if list.is_null() && n > 0 {
        return Err(CKR_ARGUMENTS_BAD);
    }
    let mut a = Attrs::new();
    for i in 0..n as usize {
        let x = list.add(i).read_unaligned();
        let v = bytes(x.pValue as *const u8, x.ulValueLen).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
        if a.insert(x.type_, v.to_vec()).is_some_and(|old| old != v) {
            return Err(CKR_TEMPLATE_INCONSISTENT);
        }
    }
    Ok(a)
}

unsafe fn mechanism(m: *const CK_MECHANISM) -> Rv<Mechanism> {
    let m = m.read_unaligned();
    let param = bytes(m.pParameter as *const u8, m.ulParameterLen).map_err(|_| CKR_MECHANISM_PARAM_INVALID)?;
    Ok(Mechanism { kind: m.mechanism, param: param.to_vec() })
}

fn pad<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut out = [b' '; N];
    let mut n = s.len().min(N);
    // Don't cut a character in half.
    while n > 0 && n < s.len() && s[n] & 0xC0 == 0x80 {
        n -= 1;
    }
    out[..n].copy_from_slice(&s[..n]);
    // Cards fill short names with zeros, programs expect spaces.
    out.iter_mut().filter(|b| **b == 0).for_each(|b| *b = b' ');
    out
}

const fn version(major: u8, minor: u8) -> CK_VERSION {
    CK_VERSION { major, minor }
}

// ---- mechanisms ----

fn mechanisms(t: &state::Token) -> Vec<(CK_MECHANISM_TYPE, CK_MECHANISM_INFO)> {
    let a = &t.abilities;
    let info = |sizes: &[u16], flags| CK_MECHANISM_INFO {
        ulMinKeySize: sizes.first().map_or(0, |s| *s as CK_ULONG),
        ulMaxKeySize: sizes.last().map_or(0, |s| *s as CK_ULONG),
        flags,
    };
    let sign = CKF_HW | CKF_SIGN | CKF_VERIFY;
    let ec = sign | CKF_EC_F_P | CKF_EC_ECPARAMETERS | CKF_EC_UNCOMPRESS;
    let mut all: Vec<_> = DIGESTS.iter().map(|d| (d.0, info(&[], CKF_DIGEST))).collect();
    if !a.rsa.is_empty() {
        all.extend(RSA.iter().map(|m| (m.0, info(&a.rsa, sign))));
    }
    if !a.ec.is_empty() {
        all.extend(EC.iter().map(|m| (m.0, info(&a.ec, ec))));
    }
    if !a.rsa_make.is_empty() {
        all.push((CKM_RSA_PKCS_KEY_PAIR_GEN, info(&a.rsa_make, CKF_HW | CKF_GENERATE_KEY_PAIR)));
    }
    if !a.ec_make.is_empty() {
        all.push((CKM_EC_KEY_PAIR_GEN, info(&a.ec_make, CKF_HW | CKF_GENERATE_KEY_PAIR)));
    }
    if a.agreement {
        all.push((CKM_ECDH1_DERIVE, info(&[], 0)));
    }
    if !a.rsa.is_empty() {
        all.extend(PSS.iter().map(|m| (m.0, info(&a.rsa, sign))));
    }
    all
}

/// Flags for tries left: used some, last one, locked.
fn tries_flags(tries: Option<u8>, [low, last, locked]: [CK_FLAGS; 3]) -> CK_FLAGS {
    match tries {
        None => 0,
        Some(n) => (if n != 3 { low } else { 0 }) | (if n == 1 { last } else { 0 }) | (if n == 0 { locked } else { 0 }),
    }
}

// ---- shared steps of the piecewise operations ----

macro_rules! operation {
    ($s:expr, $h:expr, $field:ident) => {
        $s.session($h)?.$field.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?
    };
}

macro_rules! start {
    ($s:expr, $h:expr, $field:ident, $m:expr, $key:expr, $op:ident, $forward:expr) => {{
        if $s.session($h)?.$field.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        let m = mechanism($m)?;
        let op = $op::new(&m, $s.place($h)?.2.object($key)?, $forward)?;
        $s.session($h)?.$field = Some(op);
        Ok(())
    }};
}

/// Ends an operation unless the caller only asked for a size or has to retry
/// with more room.
macro_rules! finish_cipher {
    ($s:expr, $h:expr, $field:ident, $data:expr, $out:expr, $len:expr, $one_shot:expr) => {{
        let op = operation!($s, $h, $field);
        if $one_shot && op.in_pieces {
            return Err(CKR_OPERATION_ACTIVE);
        }
        if $out.is_null() {
            put($len, op.room($data.len()) as CK_ULONG);
            return Ok(());
        }
        let mut op = $s.session($h)?.$field.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let r = give($out, $len, op.finish($s, $h, $data)?);
        if r == Err(CKR_BUFFER_TOO_SMALL) {
            $s.session($h)?.$field = Some(op);
        }
        r.map(|_| ())
    }};
}

macro_rules! update_cipher {
    ($s:expr, $h:expr, $field:ident, $data:expr, $out:expr, $len:expr) => {{
        let op = operation!($s, $h, $field);
        op.in_pieces = true;
        if room($out, $len, op.update_room($data.len()))? {
            fill($out, &op.update($data));
        }
        Ok(())
    }};
}

unsafe fn finish_sign(s: &mut State, h: CK_SESSION_HANDLE, data: &[u8], out: *mut u8, len: *mut CK_ULONG) -> Rv {
    let need = operation!(s, h, sign).signature_size();
    if !room(out, len, need)? {
        return Ok(());
    }
    let mut op = s.session(h)?.sign.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
    op.update(data);
    let sig = op.sign(s, h)?;
    if sig.len() != need {
        return Err(CKR_DEVICE_ERROR);
    }
    fill(out, &sig);
    Ok(())
}

unsafe fn finish_digest(s: &mut State, h: CK_SESSION_HANDLE, data: &[u8], out: *mut u8, len: *mut CK_ULONG) -> Rv {
    let size = operation!(s, h, digest).output_size();
    if !room(out, len, size)? {
        return Ok(());
    }
    let mut d = s.session(h)?.digest.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
    d.update(data);
    fill(out, &d.finalize());
    Ok(())
}

// ---- the functions ----

/// Writes each function twice: once for the table programs fetch, once under its
/// public name. The table never points at the public names, because another
/// library in the same program may export the same ones.
/// Pointers listed after `needs` are refused when null, before anything else.
macro_rules! functions {
    ($($name:ident($($a:ident: $t:ty),* $(,)?) needs($($p:ident),*) $body:block)*) => {
        mod table {
            use super::*;
            $(pub unsafe extern "C" fn $name($($a: $t),*) -> CK_RV {
                guard(|| {
                    if false $(|| $p.is_null())* {
                        return Err(CKR_ARGUMENTS_BAD);
                    }
                    $body
                })
            })*
            pub static LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
                version: version(2, 20),
                $($name: Some($name),)*
            };
        }
        $(#[no_mangle]
        pub unsafe extern "C" fn $name($($a: $t),*) -> CK_RV {
            table::$name($($a),*)
        })*
    };
}

type H = CK_SESSION_HANDLE;
type O = CK_OBJECT_HANDLE;
type N = CK_ULONG;
type Buf = *mut u8;
type Len = *mut CK_ULONG;
type Tmpl = *mut CK_ATTRIBUTE;
type Mech = *mut CK_MECHANISM;

const NO: Rv = Err(CKR_FUNCTION_NOT_SUPPORTED);

functions! {
    C_Initialize(args: *mut c_void) needs() {
        if !args.is_null() {
            let a = (args as *const CK_C_INITIALIZE_ARGS).read_unaligned();
            // Copied out, because Windows packs this struct tightly.
            let (create, destroy, take, release) = (a.CreateMutex, a.DestroyMutex, a.LockMutex, a.UnlockMutex);
            let given = [create.is_some(), destroy.is_some(), take.is_some(), release.is_some()];
            if !a.pReserved.is_null() || given.contains(&true) && given.contains(&false) {
                return Err(CKR_ARGUMENTS_BAD);
            }
            if a.flags & CKF_LIBRARY_CANT_CREATE_OS_THREADS != 0 {
                return Err(CKR_NEED_TO_CREATE_THREADS);
            }
        }
        let mut g = lock();
        let me = std::process::id();
        if g.as_ref().is_some_and(|(pid, _)| *pid == me) {
            return Err(CKR_CRYPTOKI_ALREADY_INITIALIZED);
        }
        *g = Some((me, State::default()));
        Ok(())
    }

    C_Finalize(reserved: *mut c_void) needs() {
        if !reserved.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        with(|_| Ok(()))?;
        *lock() = None;
        Ok(())
    }

    C_GetInfo(out: *mut CK_INFO) needs(out) {
        with(|_| {
            put(out, CK_INFO {
                cryptokiVersion: version(2, 20),
                manufacturerID: pad(b"Licna"),
                flags: 0,
                libraryDescription: pad(b"Licna ID card module"),
                libraryVersion: version(1, 0),
            });
            Ok(())
        })
    }

    C_GetFunctionList(out: *mut *mut CK_FUNCTION_LIST) needs(out) {
        put(out, &raw const table::LIST as *mut CK_FUNCTION_LIST);
        Ok(())
    }

    C_GetSlotList(present: CK_BBOOL, out: *mut CK_SLOT_ID, count: Len) needs(count) {
        with(|s| {
            // Only the size query looks again, so the second call matches the first.
            s.look(out.is_null());
            let ids: Vec<_> = (0..s.slots.len() as CK_SLOT_ID).filter(|i| present == CK_FALSE || s.has_card(*i)).collect();
            give(out, count, &ids).map(|_| ())
        })
    }

    C_GetSlotInfo(slot: CK_SLOT_ID, out: *mut CK_SLOT_INFO) needs(out) {
        with(|s| {
            s.look(true);
            let name = s.slot(slot)?.reader.as_bytes();
            let present = if s.has_card(slot) { CKF_TOKEN_PRESENT } else { 0 };
            put(out, CK_SLOT_INFO {
                slotDescription: pad(name),
                manufacturerID: pad(name),
                flags: CKF_REMOVABLE_DEVICE | CKF_HW_SLOT | present,
                hardwareVersion: version(0, 0),
                firmwareVersion: version(0, 0),
            });
            Ok(())
        })
    }

    C_GetTokenInfo(slot: CK_SLOT_ID, out: *mut CK_TOKEN_INFO) needs(out) {
        with(|s| {
            s.look(true);
            let reader = s.slot(slot)?.reader.clone();
            let t = s.token(slot)?;
            bridge_core::readers::with_card(&reader, |c| t.refresh(c)).map_err(state::rv)?;
            let mut flags = CKF_RNG | CKF_LOGIN_REQUIRED | CKF_TOKEN_INITIALIZED;
            if t.abilities.user_pin_set {
                flags |= CKF_USER_PIN_INITIALIZED;
            }
            flags |= tries_flags(t.tries.0, [CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED]);
            flags |= tries_flags(t.tries.1, [CKF_SO_PIN_COUNT_LOW, CKF_SO_PIN_FINAL_TRY, CKF_SO_PIN_LOCKED]);
            let free = t.abilities.free as CK_ULONG;
            let mut info = CK_TOKEN_INFO {
                label: pad(&t.name.label),
                manufacturerID: pad(b"Licna"),
                model: pad(b"CardEdge"),
                serialNumber: pad(&t.name.serial),
                flags,
                ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
                ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
                ulMaxPinLen: t.abilities.max_pin as CK_ULONG,
                ulMinPinLen: 4,
                ulTotalPublicMemory: free,
                ulFreePublicMemory: free,
                ulTotalPrivateMemory: free,
                ulFreePrivateMemory: free,
                hardwareVersion: version(1, 0),
                firmwareVersion: version(1, 0),
                utcTime: [0; 16],
                ..Default::default()
            };
            info.ulSessionCount = s.count(slot, false) as CK_ULONG;
            info.ulRwSessionCount = s.count(slot, true) as CK_ULONG;
            put(out, info);
            Ok(())
        })
    }

    C_GetMechanismList(slot: CK_SLOT_ID, out: *mut CK_MECHANISM_TYPE, count: Len) needs(count) {
        with(|s| {
            s.look(false);
            let all: Vec<_> = mechanisms(s.token(slot)?).into_iter().map(|m| m.0).collect();
            give(out, count, &all).map(|_| ())
        })
    }

    C_GetMechanismInfo(slot: CK_SLOT_ID, kind: CK_MECHANISM_TYPE, out: *mut CK_MECHANISM_INFO) needs(out) {
        with(|s| {
            s.look(false);
            let all = mechanisms(s.token(slot)?);
            let (_, info) = all.into_iter().find(|m| m.0 == kind).ok_or(CKR_MECHANISM_INVALID)?;
            put(out, info);
            Ok(())
        })
    }

    C_InitToken(slot: CK_SLOT_ID, pin: Buf, len: N, label: Buf) needs(pin, label) {
        with(|s| {
            let label: [u8; 32] = bytes(label, 32)?.try_into().map_err(|_| CKR_ARGUMENTS_BAD)?;
            s.prepare(slot, bytes(pin, len)?, &label)
        })
    }

    C_InitPIN(h: H, pin: Buf, len: N) needs(pin) {
        with(|s| s.init_pin(h, bytes(pin, len)?))
    }

    C_SetPIN(h: H, old: Buf, old_len: N, new: Buf, new_len: N) needs(old, new) {
        with(|s| s.set_pin(h, bytes(old, old_len)?, bytes(new, new_len)?))
    }

    C_OpenSession(slot: CK_SLOT_ID, flags: CK_FLAGS, _app: *mut c_void, _notify: CK_NOTIFY, out: *mut H) needs(out) {
        with(|s| {
            put(out, s.open(slot, flags)?);
            Ok(())
        })
    }

    C_CloseSession(h: H) needs() {
        with(|s| s.close(h))
    }

    C_CloseAllSessions(slot: CK_SLOT_ID) needs() {
        with(|s| s.close_all(slot))
    }

    C_GetSessionInfo(h: H, out: *mut CK_SESSION_INFO) needs(out) {
        with(|s| {
            let (slotID, flags) = s.session(h).map(|x| (x.slot, x.flags))?;
            let state = s.session_state(h)?;
            put(out, CK_SESSION_INFO { slotID, state, flags, ulDeviceError: 0 });
            Ok(())
        })
    }

    C_GetOperationState(_h: H, _out: Buf, _len: Len) needs() { NO }

    C_SetOperationState(_h: H, _data: Buf, _len: N, _a: O, _b: O) needs() { NO }

    C_Login(h: H, who: CK_USER_TYPE, pin: Buf, len: N) needs(pin) {
        with(|s| s.log_in(h, who, bytes(pin, len)?))
    }

    C_Logout(h: H) needs() {
        with(|s| s.log_out(h))
    }

    C_CreateObject(h: H, list: Tmpl, n: N, out: *mut O) needs(list, out) {
        with(|s| {
            put(out, make::create(s, h, template(list, n)?)?);
            Ok(())
        })
    }

    C_CopyObject(_h: H, _o: O, _list: Tmpl, _n: N, _out: *mut O) needs() { NO }

    C_DestroyObject(h: H, o: O) needs() {
        with(|s| make::destroy(s, h, o))
    }

    C_GetObjectSize(h: H, o: O, out: Len) needs(out) {
        with(|s| {
            let size: usize = s.place(h)?.2.object(o)?.attrs.values().map(Vec::len).sum();
            put(out, size as CK_ULONG);
            Ok(())
        })
    }

    C_GetAttributeValue(h: H, o: O, list: Tmpl, n: N) needs(list) {
        with(|s| {
            let o = s.place(h)?.2.object(o)?;
            let (mut secret, mut missing, mut small) = (false, false, false);
            for i in 0..n as usize {
                let at = list.add(i);
                let mut a = at.read_unaligned();
                let kind = a.type_;
                match o.attrs.get(&kind) {
                    _ if o.hides(kind) => {
                        secret = true;
                        a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    }
                    None => {
                        missing = true;
                        a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    }
                    Some(v) if a.pValue.is_null() => a.ulValueLen = v.len() as CK_ULONG,
                    Some(v) if (a.ulValueLen as usize) < v.len() => {
                        small = true;
                        a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    }
                    Some(v) => {
                        fill(a.pValue as *mut u8, v);
                        a.ulValueLen = v.len() as CK_ULONG;
                    }
                }
                at.write_unaligned(a);
            }
            match (secret, missing, small) {
                (true, ..) => Err(CKR_ATTRIBUTE_SENSITIVE),
                (_, true, _) => Err(CKR_ATTRIBUTE_TYPE_INVALID),
                (.., true) => Err(CKR_BUFFER_TOO_SMALL),
                _ => Ok(()),
            }
        })
    }

    C_SetAttributeValue(h: H, o: O, list: Tmpl, n: N) needs(list) {
        with(|s| make::change(s, h, o, template(list, n)?))
    }

    C_FindObjectsInit(h: H, list: Tmpl, n: N) needs() {
        with(|s| {
            if s.session(h)?.found.is_some() {
                return Err(CKR_OPERATION_ACTIVE);
            }
            let want = template(list, n)?;
            let t = s.place(h)?.2;
            // Last first, because they are handed out from the end.
            let found = t.objects.iter().rev().filter(|(k, o)| t.object(**k).is_ok() && o.matches(&want)).map(|(k, _)| *k).collect();
            s.session(h)?.found = Some(found);
            Ok(())
        })
    }

    C_FindObjects(h: H, out: *mut O, max: N, count: Len) needs(out, count) {
        with(|s| {
            let found = operation!(s, h, found);
            let rest = found.len().saturating_sub(max as usize);
            let now: Vec<_> = found.split_off(rest).into_iter().rev().collect();
            fill(out, &now);
            put(count, now.len() as CK_ULONG);
            Ok(())
        })
    }

    C_FindObjectsFinal(h: H) needs() {
        with(|s| s.session(h)?.found.take().map(|_| ()).ok_or(CKR_OPERATION_NOT_INITIALIZED))
    }

    C_EncryptInit(h: H, m: Mech, key: O) needs(m) {
        with(|s| start!(s, h, encrypt, m, key, CipherOp, true))
    }

    C_Encrypt(h: H, data: Buf, n: N, out: Buf, len: Len) needs(len) {
        with(|s| finish_cipher!(s, h, encrypt, input(data, n)?, out, len, true))
    }

    C_EncryptUpdate(h: H, data: Buf, n: N, out: Buf, len: Len) needs(len) {
        with(|s| update_cipher!(s, h, encrypt, input(data, n)?, out, len))
    }

    C_EncryptFinal(h: H, out: Buf, len: Len) needs(len) {
        with(|s| finish_cipher!(s, h, encrypt, &[0u8; 0], out, len, false))
    }

    C_DecryptInit(h: H, m: Mech, key: O) needs(m) {
        with(|s| start!(s, h, decrypt, m, key, CipherOp, false))
    }

    C_Decrypt(h: H, data: Buf, n: N, out: Buf, len: Len) needs(len) {
        with(|s| finish_cipher!(s, h, decrypt, input(data, n)?, out, len, true))
    }

    C_DecryptUpdate(h: H, data: Buf, n: N, out: Buf, len: Len) needs(len) {
        with(|s| update_cipher!(s, h, decrypt, input(data, n)?, out, len))
    }

    C_DecryptFinal(h: H, out: Buf, len: Len) needs(len) {
        with(|s| finish_cipher!(s, h, decrypt, &[0u8; 0], out, len, false))
    }

    C_DigestInit(h: H, m: Mech) needs(m) {
        with(|s| {
            if s.session(h)?.digest.is_some() {
                return Err(CKR_OPERATION_ACTIVE);
            }
            let kind = mechanism(m)?.kind;
            let hash: Hash = DIGESTS.iter().find(|d| d.0 == kind).ok_or(CKR_MECHANISM_INVALID)?.1;
            s.session(h)?.digest = Some(hash.start());
            Ok(())
        })
    }

    C_Digest(h: H, data: Buf, n: N, out: Buf, len: Len) needs(len) {
        with(|s| finish_digest(s, h, input(data, n)?, out, len))
    }

    C_DigestUpdate(h: H, data: Buf, n: N) needs(data) {
        with(|s| {
            operation!(s, h, digest).update(input(data, n)?);
            Ok(())
        })
    }

    C_DigestKey(h: H, _key: O) needs() {
        with(|s| {
            operation!(s, h, digest);
            Err(CKR_KEY_INDIGESTIBLE)
        })
    }

    C_DigestFinal(h: H, out: Buf, len: Len) needs(len) {
        with(|s| finish_digest(s, h, &[], out, len))
    }

    C_SignInit(h: H, m: Mech, key: O) needs(m) {
        with(|s| start!(s, h, sign, m, key, SignOp, true))
    }

    C_Sign(h: H, data: Buf, n: N, out: Buf, len: Len) needs(len) {
        with(|s| {
            if operation!(s, h, sign).in_pieces {
                return Err(CKR_OPERATION_ACTIVE);
            }
            finish_sign(s, h, input(data, n)?, out, len)
        })
    }

    C_SignUpdate(h: H, data: Buf, n: N) needs(data) {
        with(|s| {
            let op = operation!(s, h, sign);
            op.in_pieces = true;
            op.update(input(data, n)?);
            Ok(())
        })
    }

    C_SignFinal(h: H, out: Buf, len: Len) needs(len) {
        with(|s| finish_sign(s, h, &[], out, len))
    }

    C_SignRecoverInit(_h: H, _m: Mech, _key: O) needs() { NO }

    C_SignRecover(_h: H, _data: Buf, _n: N, _out: Buf, _len: Len) needs() { NO }

    C_VerifyInit(h: H, m: Mech, key: O) needs(m) {
        with(|s| start!(s, h, verify, m, key, SignOp, false))
    }

    C_Verify(h: H, data: Buf, n: N, sig: Buf, len: N) needs(data, sig) {
        with(|s| {
            if operation!(s, h, verify).in_pieces {
                return Err(CKR_OPERATION_ACTIVE);
            }
            let (data, sig) = (input(data, n)?, input(sig, len)?);
            let mut op = s.session(h)?.verify.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
            op.update(data);
            op.verify(sig)
        })
    }

    C_VerifyUpdate(h: H, data: Buf, n: N) needs(data) {
        with(|s| {
            let op = operation!(s, h, verify);
            op.in_pieces = true;
            op.update(input(data, n)?);
            Ok(())
        })
    }

    C_VerifyFinal(h: H, sig: Buf, len: N) needs(sig) {
        with(|s| {
            let sig = input(sig, len)?;
            s.session(h)?.verify.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?.verify(sig)
        })
    }

    C_VerifyRecoverInit(_h: H, _m: Mech, _key: O) needs() { NO }

    C_VerifyRecover(_h: H, _sig: Buf, _n: N, _out: Buf, _len: Len) needs() { NO }

    C_DigestEncryptUpdate(_h: H, _data: Buf, _n: N, _out: Buf, _len: Len) needs() { NO }

    C_DecryptDigestUpdate(_h: H, _data: Buf, _n: N, _out: Buf, _len: Len) needs() { NO }

    C_SignEncryptUpdate(_h: H, _data: Buf, _n: N, _out: Buf, _len: Len) needs() { NO }

    C_DecryptVerifyUpdate(_h: H, _data: Buf, _n: N, _out: Buf, _len: Len) needs() { NO }

    C_GenerateKey(h: H, m: Mech, list: Tmpl, n: N, out: *mut O) needs(m, out) {
        with(|s| {
            put(out, make::secret_key(s, h, &mechanism(m)?, template(list, n)?)?);
            Ok(())
        })
    }

    C_GenerateKeyPair(h: H, m: Mech, public: Tmpl, public_n: N, private: Tmpl, private_n: N, out_public: *mut O, out_private: *mut O)
    needs(m, public, private, out_public, out_private) {
        with(|s| {
            let (a, b) = make::key_pair(s, h, &mechanism(m)?, template(public, public_n)?, template(private, private_n)?)?;
            put(out_public, a);
            put(out_private, b);
            Ok(())
        })
    }

    C_WrapKey(_h: H, _m: Mech, _a: O, _b: O, _out: Buf, _len: Len) needs() { NO }

    C_UnwrapKey(_h: H, _m: Mech, _key: O, _data: Buf, _n: N, _list: Tmpl, _count: N, _out: *mut O) needs() { NO }

    C_DeriveKey(h: H, m: Mech, key: O, list: Tmpl, n: N, out: *mut O) needs(m, out) {
        with(|s| {
            let m = m.read_unaligned();
            if m.mechanism != CKM_ECDH1_DERIVE {
                return Err(CKR_MECHANISM_INVALID);
            }
            if m.pParameter.is_null() || (m.ulParameterLen as usize) < size_of::<CK_ECDH1_DERIVE_PARAMS>() {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            let p = (m.pParameter as *const CK_ECDH1_DERIVE_PARAMS).read_unaligned();
            let point = bytes(p.pPublicData, p.ulPublicDataLen)?.to_vec();
            put(out, make::derive(s, h, &make::Agreement { digest: p.kdf, point }, key, template(list, n)?)?);
            Ok(())
        })
    }

    C_SeedRandom(h: H, _seed: Buf, _n: N) needs() {
        with(|s| {
            s.session(h)?;
            Err(CKR_RANDOM_SEED_NOT_SUPPORTED)
        })
    }

    C_GenerateRandom(h: H, out: Buf, n: N) needs(out) {
        with(|s| {
            let slot = s.session(h)?.slot;
            // In pieces, so a huge request doesn't need as much memory again.
            for at in (0..n as usize).step_by(4096) {
                let part = (n as usize - at).min(4096);
                fill(out.add(at), &s.on_card(slot, |c| c.random(part))?);
            }
            Ok(())
        })
    }

    C_GetFunctionStatus(_h: H) needs() { Err(CKR_FUNCTION_NOT_PARALLEL) }

    C_CancelFunction(_h: H) needs() { Err(CKR_FUNCTION_NOT_PARALLEL) }

    C_WaitForSlotEvent(_flags: CK_FLAGS, _slot: *mut CK_SLOT_ID, _reserved: *mut c_void) needs() { NO }
}

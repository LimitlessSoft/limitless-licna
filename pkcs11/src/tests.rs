//! Drives the library through its public functions, as a program would, against
//! the practice card in a folder of its own.

use super::*;
use bridge_core::crypto;
use bridge_core::practice;
use bridge_core::store::{self, Settings};
use std::ptr::null_mut;

const SO_PIN: [u8; 48] = [b'0'; 48];
const RW: CK_FLAGS = CKF_SERIAL_SESSION | CKF_RW_SESSION;

fn ok(r: CK_RV) {
    assert_eq!(r, CKR_OK, "failed with {r:#x}");
}

/// A template that owns its values.
struct T(Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>);

impl T {
    fn raw(&mut self) -> Vec<CK_ATTRIBUTE> {
        self.0
            .iter_mut()
            .map(|(t, v)| CK_ATTRIBUTE { type_: *t, pValue: v.as_mut_ptr().cast(), ulValueLen: v.len() as N })
            .collect()
    }
}

fn n(v: CK_ULONG) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

fn mech(kind: CK_MECHANISM_TYPE, param: &mut [u8]) -> CK_MECHANISM {
    let p = if param.is_empty() { null_mut() } else { param.as_mut_ptr().cast() };
    CK_MECHANISM { mechanism: kind, pParameter: p, ulParameterLen: param.len() as N }
}

unsafe fn open(flags: CK_FLAGS) -> H {
    let mut h = 0;
    ok(C_OpenSession(practice_slot(), flags, null_mut(), None, &mut h));
    h
}

unsafe fn practice_slot() -> CK_SLOT_ID {
    let mut count = 0;
    ok(C_GetSlotList(CK_TRUE, null_mut(), &mut count));
    let mut ids = vec![0; count as usize];
    ok(C_GetSlotList(CK_TRUE, ids.as_mut_ptr(), &mut count));
    ids.into_iter()
        .find(|id| {
            let mut i = CK_SLOT_INFO::default();
            ok(C_GetSlotInfo(*id, &mut i));
            i.slotDescription.starts_with(practice::READER.as_bytes())
        })
        .expect("practice reader")
}

unsafe fn login(h: H, pin: &str) -> CK_RV {
    C_Login(h, CKU_USER, pin.as_ptr() as Buf, pin.len() as N)
}

unsafe fn find(h: H, want: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>) -> Vec<O> {
    let mut t = T(want);
    let mut raw = t.raw();
    ok(C_FindObjectsInit(h, raw.as_mut_ptr(), raw.len() as N));
    let (mut all, mut one, mut count) = (vec![], [0; 3], 0);
    loop {
        ok(C_FindObjects(h, one.as_mut_ptr(), 3, &mut count));
        if count == 0 {
            break;
        }
        all.extend(&one[..count as usize]);
    }
    ok(C_FindObjectsFinal(h));
    all
}

unsafe fn attr(h: H, o: O, t: CK_ATTRIBUTE_TYPE) -> Result<Vec<u8>, CK_RV> {
    let mut a = CK_ATTRIBUTE { type_: t, pValue: null_mut(), ulValueLen: 0 };
    let r = C_GetAttributeValue(h, o, &mut a, 1);
    if r != CKR_OK {
        assert_eq!({ a.ulValueLen }, CK_UNAVAILABLE_INFORMATION);
        return Err(r);
    }
    let mut v = vec![0u8; a.ulValueLen as usize];
    a.pValue = v.as_mut_ptr().cast();
    ok(C_GetAttributeValue(h, o, &mut a, 1));
    Ok(v)
}

type Whole = unsafe extern "C" fn(H, Buf, N, Buf, Len) -> CK_RV;

/// Asks for the size, tries too little room, then really runs.
unsafe fn run(f: Whole, h: H, data: &[u8]) -> Result<Vec<u8>, CK_RV> {
    let d = data.as_ptr() as Buf;
    let mut len = 0;
    match f(h, d, data.len() as N, null_mut(), &mut len) {
        CKR_OK => {}
        e => return Err(e),
    }
    let mut out = vec![0u8; len as usize];
    let mut short = 1;
    let r = f(h, d, data.len() as N, out.as_mut_ptr(), &mut short);
    if r != CKR_BUFFER_TOO_SMALL {
        return Err(r);
    }
    assert!(short <= len);
    match f(h, d, data.len() as N, out.as_mut_ptr(), &mut len) {
        CKR_OK => {}
        e => return Err(e),
    }
    out.truncate(len as usize);
    Ok(out)
}

unsafe fn sign_and_check(h: H, private: O, public: O, m: &mut CK_MECHANISM, data: &[u8]) {
    ok(C_SignInit(h, m, private));
    let sig = run(C_Sign, h, data).unwrap();
    assert_eq!(C_Sign(h, data.as_ptr() as Buf, 1, null_mut(), &mut 0), CKR_OPERATION_NOT_INITIALIZED);
    ok(C_VerifyInit(h, m, public));
    ok(C_Verify(h, data.as_ptr() as Buf, data.len() as N, sig.as_ptr() as Buf, sig.len() as N));
    let mut bad = sig.clone();
    bad[20] ^= 1;
    ok(C_VerifyInit(h, m, public));
    assert_eq!(C_Verify(h, data.as_ptr() as Buf, data.len() as N, bad.as_ptr() as Buf, bad.len() as N), CKR_SIGNATURE_INVALID);
    // The same in pieces.
    if !matches!(m.mechanism, CKM_RSA_PKCS | CKM_RSA_X_509 | CKM_ECDSA) {
        ok(C_SignInit(h, m, private));
        for p in data.chunks(7) {
            ok(C_SignUpdate(h, p.as_ptr() as Buf, p.len() as N));
        }
        let mut sig = vec![0u8; 600];
        let mut len = 600;
        ok(C_SignFinal(h, sig.as_mut_ptr(), &mut len));
        ok(C_VerifyInit(h, m, public));
        ok(C_VerifyUpdate(h, data.as_ptr() as Buf, data.len() as N));
        ok(C_VerifyFinal(h, sig.as_mut_ptr(), len));
    }
}

/// One long story, because the library has one state per process.
#[test]
fn a_program_uses_every_function() {
    let home = std::env::temp_dir().join(format!("card-bridge-test-{}", std::process::id()));
    std::env::set_var("CARD_BRIDGE_HOME", &home);
    std::env::set_var(bridge_core::readers::PRACTICE_ONLY, "1");
    unsafe {
        start_and_info();
        sessions_and_pins();
        objects_on_the_card();
        keys_made_on_the_card();
        temporary_keys();
        admin();
        ok(C_Finalize(null_mut()));
    }
    std::fs::remove_dir_all(home).unwrap();
}

unsafe fn start_and_info() {
    // A missing pointer is reported before a missing start, as in the original.
    assert_eq!(C_GetInfo(null_mut()), CKR_ARGUMENTS_BAD);
    assert_eq!(C_CloseSession(1), CKR_CRYPTOKI_NOT_INITIALIZED);
    assert_eq!(C_Finalize(null_mut()), CKR_CRYPTOKI_NOT_INITIALIZED);
    let mut args = CK_C_INITIALIZE_ARGS { flags: CKF_LIBRARY_CANT_CREATE_OS_THREADS, ..Default::default() };
    assert_eq!(C_Initialize((&raw mut args).cast()), CKR_NEED_TO_CREATE_THREADS);
    args.flags = CKF_OS_LOCKING_OK;
    ok(C_Initialize((&raw mut args).cast()));
    assert_eq!(C_Initialize(null_mut()), CKR_CRYPTOKI_ALREADY_INITIALIZED);
    let mut list = null_mut();
    ok(C_GetFunctionList(&mut list));
    assert_eq!(((*list).version.major, (*list).version.minor), (2, 20));
    let mut info = CK_INFO::default();
    ok((*list).C_GetInfo.unwrap()(&mut info));
    assert_eq!((info.cryptokiVersion.minor, info.libraryVersion.major), (20, 1));

    let slot = practice_slot();
    let mut t = CK_TOKEN_INFO::default();
    assert_eq!(C_GetTokenInfo(99, &mut t), CKR_SLOT_ID_INVALID);
    ok(C_GetTokenInfo(slot, &mut t));
    assert!(t.label.starts_with(b"Practice card  "));
    assert_eq!(&t.serialNumber, b"PRACTICE00000001");
    assert_eq!((t.flags, t.ulMaxPinLen, t.ulMinPinLen), (0x40D, 8, 4));

    let mut count = 0;
    ok(C_GetMechanismList(slot, null_mut(), &mut count));
    let mut all = vec![0; count as usize];
    ok(C_GetMechanismList(slot, all.as_mut_ptr(), &mut count));
    // The original's list in the original's order, then our PSS extras.
    let original = [
        0x210, 0x220, 0x255, 0x250, 0x260, 0x270, 0x240, 1, 3, 8, 5, 6, 0x46, 0x40, 0x41, 0x42, 0x1041, 0x1042, 0x1043,
        0x1044, 0x1045, 0x1046, 0, 0x1040, 0x1050,
    ];
    assert_eq!(all[..original.len()], original);
    assert_eq!(all.len(), original.len() + 5);
    let mut i = CK_MECHANISM_INFO::default();
    ok(C_GetMechanismInfo(slot, CKM_SHA256_RSA_PKCS, &mut i));
    assert_eq!((i.ulMinKeySize, i.ulMaxKeySize, i.flags), (2048, 2048, 0x2801));
    ok(C_GetMechanismInfo(slot, CKM_ECDSA, &mut i));
    assert_eq!((i.ulMinKeySize, i.ulMaxKeySize, i.flags), (256, 521, 0x1502801));
    assert_eq!(C_GetMechanismInfo(slot, CKM_AES_CBC, &mut i), CKR_MECHANISM_INVALID);
    assert_eq!(C_WaitForSlotEvent(0, null_mut(), null_mut()), CKR_FUNCTION_NOT_SUPPORTED);
    assert_eq!(C_CancelFunction(0), CKR_FUNCTION_NOT_PARALLEL);
}

unsafe fn sessions_and_pins() {
    let slot = practice_slot();
    let mut h = 0;
    assert_eq!(C_OpenSession(slot, 0, null_mut(), None, &mut h), CKR_SESSION_PARALLEL_NOT_SUPPORTED);
    let ro = open(CKF_SERIAL_SESSION);
    let rw = open(RW);
    assert_eq!((ro & 0x8000, rw & 0x8000), (0x8000, 0));
    let state = |h| {
        let mut i = CK_SESSION_INFO::default();
        ok(C_GetSessionInfo(h, &mut i));
        i.state
    };
    assert_eq!((state(ro), state(rw)), (0, 2));
    assert_eq!(C_Login(ro, 9, b"1".as_ptr() as Buf, 1), CKR_USER_TYPE_INVALID);
    assert_eq!(C_Login(rw, CKU_SO, SO_PIN.as_ptr() as Buf, 48), CKR_SESSION_READ_ONLY_EXISTS);
    assert_eq!(login(ro, "123456789"), CKR_PIN_INCORRECT);
    assert_eq!(login(ro, "9999"), CKR_PIN_INCORRECT);
    let mut t = CK_TOKEN_INFO::default();
    ok(C_GetTokenInfo(slot, &mut t));
    assert_eq!((t.flags & CKF_USER_PIN_COUNT_LOW != 0, t.ulSessionCount, t.ulRwSessionCount), (true, 2, 1));
    ok(login(ro, "1234"));
    assert_eq!((state(ro), state(rw)), (1, 3));
    assert_eq!(login(rw, "1234"), CKR_USER_ALREADY_LOGGED_IN);
    let set = |h, a: &str, b: &str| C_SetPIN(h, a.as_ptr() as Buf, a.len() as N, b.as_ptr() as Buf, b.len() as N);
    assert_eq!(set(ro, "1234", "5555"), CKR_SESSION_READ_ONLY);
    assert_eq!(set(rw, "1234", "555"), CKR_PIN_LEN_RANGE);
    assert_eq!(set(rw, "4321", "5555"), CKR_PIN_INCORRECT);
    ok(set(rw, "1234", "5555"));
    ok(set(rw, "5555", "1234"));
    assert_eq!(C_InitPIN(rw, b"1234".as_ptr() as Buf, 4), CKR_USER_NOT_LOGGED_IN);
    let mut r = vec![0u8; 5000];
    ok(C_GenerateRandom(ro, r.as_mut_ptr(), 5000));
    assert!(r[4990..].iter().any(|b| *b != 0));
    assert_eq!(C_SeedRandom(ro, r.as_mut_ptr(), 4), CKR_RANDOM_SEED_NOT_SUPPORTED);
    ok(C_Logout(ro));
    assert_eq!(C_Logout(ro), CKR_USER_NOT_LOGGED_IN);
    ok(login(ro, "1234"));
    // Closing the last session logs out.
    ok(C_CloseAllSessions(slot));
    assert_eq!(C_CloseSession(ro), CKR_SESSION_HANDLE_INVALID);
    let h = open(CKF_SERIAL_SESSION);
    assert_eq!(state(h), 0);
    ok(C_CloseSession(h));
}

unsafe fn objects_on_the_card() {
    let h = open(RW);
    let certs = find(h, vec![(CKA_CLASS, n(CKO_CERTIFICATE))]);
    assert_eq!(certs.len(), 2);
    assert!(certs.iter().all(|c| c & 0x8000_0000 != 0));
    let der = attr(h, certs[0], CKA_VALUE).unwrap();
    assert_eq!(attr(h, certs[0], CKA_CHECK_VALUE).unwrap(), Hash::Sha1.digest(&der)[..3]);
    assert!(find(h, vec![(CKA_CLASS, n(CKO_PRIVATE_KEY))]).is_empty());
    assert_eq!(find(h, vec![]).len(), 4);
    ok(login(h, "1234"));
    let id = attr(h, certs[0], CKA_ID).unwrap();
    let private = find(h, vec![(CKA_CLASS, n(CKO_PRIVATE_KEY)), (CKA_ID, id.clone())])[0];
    let public = find(h, vec![(CKA_CLASS, n(CKO_PUBLIC_KEY)), (CKA_ID, id.clone())])[0];
    assert_eq!(attr(h, private, CKA_PRIVATE_EXPONENT), Err(CKR_ATTRIBUTE_SENSITIVE));
    assert_eq!(attr(h, private, CKA_EC_POINT), Err(CKR_ATTRIBUTE_TYPE_INVALID));
    assert_eq!(attr(h, private, CKA_MODULUS), attr(h, public, CKA_MODULUS));
    assert_eq!(attr(h, public, CKA_MODULUS_BITS).unwrap(), n(2048));

    // Every way to sign with RSA, checked by the library and by the certificate.
    for (kind, _) in &RSA[2..] {
        sign_and_check(h, private, public, &mut mech(*kind, &mut []), b"a longer message to sign");
    }
    sign_and_check(h, private, public, &mut mech(CKM_RSA_PKCS, &mut []), &[5; 35]);
    sign_and_check(h, private, public, &mut mech(CKM_RSA_X_509, &mut []), &[&[0u8][..], &[7; 255]].concat());
    let mut pss = [n(CKM_SHA256), n(CKG_MGF1_SHA256), n(32)].concat();
    sign_and_check(h, private, public, &mut mech(CKM_SHA256_RSA_PKCS_PSS, &mut pss), b"message");
    sign_and_check(h, private, public, &mut mech(CKM_RSA_PKCS_PSS, &mut pss), &[1; 32]);
    ok(C_SignInit(h, &mut mech(CKM_SHA256_RSA_PKCS, &mut []), private));
    assert_eq!(C_SignInit(h, &mut mech(CKM_RSA_PKCS, &mut []), private), CKR_OPERATION_ACTIVE);
    let sig = run(C_Sign, h, b"checked elsewhere").unwrap();
    let digest = Hash::Sha256.digest(b"checked elsewhere");
    assert!(crypto::verify(&der, crypto::Algorithm::Pkcs1(Hash::Sha256), &digest, &sig).unwrap());
    let init = |kind, param: &mut [u8], key| C_SignInit(h, &mut mech(kind, param), key);
    assert_eq!(init(CKM_RSA_PKCS, &mut [1], private), CKR_MECHANISM_PARAM_INVALID);
    assert_eq!(init(CKM_AES_ECB, &mut [], private), CKR_MECHANISM_INVALID);
    assert_eq!(init(CKM_ECDSA, &mut [], private), CKR_KEY_TYPE_INCONSISTENT);
    assert_eq!(init(CKM_RSA_PKCS, &mut [], certs[0]), CKR_KEY_TYPE_INCONSISTENT);
    assert_eq!(init(CKM_RSA_PKCS, &mut [], 12345), CKR_OBJECT_HANDLE_INVALID);
    ok(init(CKM_RSA_PKCS, &mut [], private));
    let mut out = [0u8; 256];
    assert_eq!(C_Sign(h, [1; 246].as_mut_ptr(), 246, out.as_mut_ptr(), &mut 256), CKR_DATA_LEN_RANGE);

    // Only the sign-in key may decrypt.
    for (key, class) in [(public, CKM_RSA_PKCS), (public, CKM_RSA_X_509)] {
        let data = if class == CKM_RSA_PKCS { b"secret".to_vec() } else { [&[0u8][..], &[9; 255]].concat() };
        ok(C_EncryptInit(h, &mut mech(class, &mut []), key));
        let sealed = run(C_Encrypt, h, &data).unwrap();
        ok(C_DecryptInit(h, &mut mech(class, &mut []), private));
        assert_eq!(run(C_Decrypt, h, &sealed).unwrap(), data);
    }
    let other = find(h, vec![(CKA_CLASS, n(CKO_PRIVATE_KEY)), (CKA_DECRYPT, vec![0])])[0];
    assert_eq!(C_DecryptInit(h, &mut mech(CKM_RSA_PKCS, &mut []), other), CKR_KEY_FUNCTION_NOT_PERMITTED);

    // Data objects, open and private, survive a new login.
    let create = |h, t: &mut T| {
        let mut o = 0;
        let mut raw = t.raw();
        let r = C_CreateObject(h, raw.as_mut_ptr(), raw.len() as N, &mut o);
        if r == CKR_OK { Ok(o) } else { Err(r) }
    };
    let data = |private: u8, label: &str| {
        T(vec![
            (CKA_CLASS, n(CKO_DATA)),
            (CKA_TOKEN, vec![1]),
            (CKA_PRIVATE, vec![private]),
            (CKA_LABEL, label.into()),
            (CKA_APPLICATION, b"tests".to_vec()),
            (CKA_VALUE, vec![private + 1; 300]),
        ])
    };
    create(h, &mut data(0, "open")).unwrap();
    create(h, &mut data(1, "hidden")).unwrap();
    assert_eq!(create(h, &mut data(1, &"x".repeat(65))), Err(CKR_ATTRIBUTE_VALUE_INVALID));
    assert_eq!(create(h, &mut T(vec![(CKA_TOKEN, vec![1])])), Err(CKR_TEMPLATE_INCOMPLETE));
    assert_eq!(create(h, &mut T(vec![(CKA_CLASS, n(CKO_DATA)), (CKA_MODULUS, vec![1])])), Err(CKR_ATTRIBUTE_TYPE_INVALID));
    ok(C_CloseSession(h));
    let h = open(RW);
    let everything = || find(h, vec![(CKA_CLASS, n(CKO_DATA))]);
    let one = everything();
    assert_eq!(one.len(), 1);
    assert_eq!(attr(h, one[0], CKA_VALUE).unwrap(), [1; 300]);
    assert_eq!(C_DestroyObject(h, one[0]), CKR_USER_NOT_LOGGED_IN);
    ok(login(h, "1234"));
    assert_eq!(everything().len(), 2);
    let hidden = find(h, vec![(CKA_LABEL, b"hidden".to_vec())])[0];
    let set = |h, o, list: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>| {
        let mut t = T(list);
        let mut raw = t.raw();
        C_SetAttributeValue(h, o, raw.as_mut_ptr(), raw.len() as N)
    };
    ok(set(h, hidden, vec![(CKA_LABEL, b"renamed".to_vec()), (CKA_VALUE, vec![8; 900])]));
    assert_eq!(set(h, hidden, vec![(CKA_PRIVATE, vec![0])]), CKR_ATTRIBUTE_READ_ONLY);
    let ro = open(CKF_SERIAL_SESSION);
    assert_eq!(set(ro, hidden, vec![(CKA_LABEL, b"no".to_vec())]), CKR_SESSION_READ_ONLY);
    let mut size = 0;
    ok(C_GetObjectSize(h, hidden, &mut size));
    assert!(size > 900);
    ok(C_Logout(h));
    assert_eq!(everything().len(), 1);
    assert_eq!(C_GetObjectSize(h, hidden, &mut size), CKR_OBJECT_HANDLE_INVALID);
    ok(login(h, "1234"));
    let hidden = find(h, vec![(CKA_LABEL, b"renamed".to_vec())])[0];
    assert_eq!(attr(h, hidden, CKA_VALUE).unwrap(), [8; 900]);
    // Nothing leaves the card until the person allows deleting.
    assert_eq!(C_DestroyObject(h, hidden), CKR_TOKEN_WRITE_PROTECTED);
    Settings { allow_deleting: true, ..Settings::load() }.save().unwrap();
    for o in everything() {
        ok(C_DestroyObject(h, o));
    }
    assert!(everything().is_empty());
    // A certificate can be renamed but its content can't change.
    let cert = find(h, vec![(CKA_CLASS, n(CKO_CERTIFICATE))])[0];
    ok(set(h, cert, vec![(CKA_LABEL, b"Mine".to_vec())]));
    assert_eq!(set(h, cert, vec![(CKA_ISSUER, vec![1])]), CKR_ATTRIBUTE_READ_ONLY);
    ok(C_CloseAllSessions(practice_slot()));
    let h = open(CKF_SERIAL_SESSION);
    assert_eq!(find(h, vec![(CKA_LABEL, b"Mine".to_vec())]).len(), 1);
    ok(C_CloseSession(h));

    // Real ID cards of an older kind can't say what a key may be used for. Their
    // keys must still show up, each with the id of its certificate.
    let older = |on| {
        let mut card = store::load_practice().unwrap();
        card.older = on;
        store::save_practice(&card).unwrap();
    };
    older(true);
    let h = open(CKF_SERIAL_SESSION);
    ok(login(h, "1234"));
    let certs = find(h, vec![(CKA_CLASS, n(CKO_CERTIFICATE))]);
    assert_eq!(certs.len(), 2);
    for (cert, decrypts) in certs.into_iter().zip([1, 0]) {
        let id = attr(h, cert, CKA_ID).unwrap();
        let key = find(h, vec![(CKA_CLASS, n(CKO_PRIVATE_KEY)), (CKA_ID, id.clone())]);
        assert_eq!(key.len(), 1);
        assert_eq!(attr(h, key[0], CKA_SIGN).unwrap(), [1]);
        assert_eq!(attr(h, key[0], CKA_DECRYPT).unwrap(), [decrypts]);
        assert_eq!(find(h, vec![(CKA_CLASS, n(CKO_PUBLIC_KEY)), (CKA_ID, id)]).len(), 1);
    }
    ok(C_CloseSession(h));
    older(false);
}

unsafe fn pair(h: H, kind: CK_MECHANISM_TYPE, public: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>, private: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>) -> Result<(O, O), CK_RV> {
    let (mut a, mut b) = (T(public), T(private));
    let (mut ra, mut rb) = (a.raw(), b.raw());
    let (mut x, mut y) = (0, 0);
    let r = C_GenerateKeyPair(h, &mut mech(kind, &mut []), ra.as_mut_ptr(), ra.len() as N, rb.as_mut_ptr(), rb.len() as N, &mut x, &mut y);
    if r == CKR_OK { Ok((x, y)) } else { Err(r) }
}

unsafe fn keys_made_on_the_card() {
    let h = open(RW);
    let size = |b| vec![(CKA_MODULUS_BITS, n(b)), (CKA_TOKEN, vec![1])];
    let named = || vec![(CKA_TOKEN, vec![1]), (CKA_ID, vec![0x77]), (CKA_LABEL, b"new key".to_vec()), (CKA_DECRYPT, vec![1])];
    assert_eq!(pair(h, CKM_RSA_PKCS_KEY_PAIR_GEN, size(2048), named()), Err(CKR_USER_NOT_LOGGED_IN));
    ok(login(h, "1234"));
    assert_eq!(pair(h, CKM_RSA_PKCS_KEY_PAIR_GEN, vec![], named()), Err(CKR_TEMPLATE_INCOMPLETE));
    assert_eq!(pair(h, CKM_RSA_PKCS_KEY_PAIR_GEN, size(1000), named()), Err(CKR_TEMPLATE_INCONSISTENT));
    let (public, private) = pair(h, CKM_RSA_PKCS_KEY_PAIR_GEN, size(2048), named()).unwrap();
    assert_eq!(attr(h, public, CKA_LABEL).unwrap(), b"new key");
    assert_eq!(attr(h, private, CKA_LOCAL).unwrap(), [1]);
    assert_eq!(attr(h, private, CKA_NEVER_EXTRACTABLE).unwrap(), [1]);
    sign_and_check(h, private, public, &mut mech(CKM_SHA256_RSA_PKCS, &mut []), b"with the new key");

    // A certificate finds its key by ID.
    let cert = find(h, vec![(CKA_CLASS, n(CKO_CERTIFICATE))])[0];
    let der = attr(h, cert, CKA_VALUE).unwrap();
    let make = |id: u8| {
        let mut t = T(vec![
            (CKA_CLASS, n(CKO_CERTIFICATE)),
            (CKA_CERTIFICATE_TYPE, n(CKC_X_509)),
            (CKA_TOKEN, vec![1]),
            (CKA_ID, vec![id]),
            (CKA_VALUE, der.clone()),
        ]);
        let (mut raw, mut o) = (t.raw(), 0);
        (C_CreateObject(h, raw.as_mut_ptr(), raw.len() as N, &mut o), o)
    };
    assert_eq!(make(0x55).0, CKR_ATTRIBUTE_VALUE_INVALID);
    let (r, added) = make(0x77);
    ok(r);
    assert_eq!(find(h, vec![(CKA_ID, vec![0x77])]).len(), 3);
    ok(C_DestroyObject(h, added));
    assert_eq!(C_DestroyObject(h, public), CKR_ACTION_PROHIBITED);
    ok(C_DestroyObject(h, private));
    assert!(find(h, vec![(CKA_ID, vec![0x77])]).is_empty());

    // A key brought from outside.
    let k = practice::rsa_parts(&practice::new_rsa(2048).unwrap()).unwrap();
    let mut t = T(vec![
        (CKA_CLASS, n(CKO_PRIVATE_KEY)),
        (CKA_KEY_TYPE, n(CKK_RSA)),
        (CKA_TOKEN, vec![1]),
        (CKA_ID, vec![0x66]),
        (CKA_MODULUS, k.n.clone()),
        (CKA_PUBLIC_EXPONENT, k.e.clone()),
        (CKA_PRIVATE_EXPONENT, k.d.clone()),
        (CKA_PRIME_1, k.p.clone()),
        (CKA_PRIME_2, k.q.clone()),
        (CKA_EXPONENT_1, k.dp.clone()),
        (CKA_EXPONENT_2, k.dq.clone()),
        (CKA_COEFFICIENT, k.qinv.clone()),
    ]);
    let (mut raw, mut private) = (t.raw(), 0);
    ok(C_CreateObject(h, raw.as_mut_ptr(), raw.len() as N, &mut private));
    let public = find(h, vec![(CKA_ID, vec![0x66]), (CKA_CLASS, n(CKO_PUBLIC_KEY))])[0];
    sign_and_check(h, private, public, &mut mech(CKM_SHA1_RSA_PKCS, &mut []), b"with the brought key");
    ok(C_DestroyObject(h, private));
    // The same key without its last part is refused.
    t.0.pop();
    let mut raw = t.raw();
    assert_eq!(C_CreateObject(h, raw.as_mut_ptr(), raw.len() as N, &mut private), CKR_TEMPLATE_INCOMPLETE);
    // As a temporary object the whole key works too.
    t.0.push((CKA_COEFFICIENT, k.qinv.clone()));
    t.0[2].1 = vec![0];
    let mut raw = t.raw();
    ok(C_CreateObject(h, raw.as_mut_ptr(), raw.len() as N, &mut private));
    ok(C_SignInit(h, &mut mech(CKM_SHA256_RSA_PKCS, &mut []), private));
    assert_eq!(run(C_Sign, h, b"x").unwrap().len(), 256);
    ok(C_DestroyObject(h, private));

    // Elliptic curves: sign, check, agree on a secret.
    for curve in bridge_core::ec::Curve::ALL {
        let params = vec![(CKA_EC_PARAMS, curve.params().to_vec()), (CKA_TOKEN, vec![1])];
        let wants = vec![(CKA_DERIVE, vec![1]), (CKA_TOKEN, vec![1]), (CKA_ID, vec![0x44])];
        let (public, private) = pair(h, CKM_EC_KEY_PAIR_GEN, params, wants).unwrap();
        for (kind, _) in &EC[1..] {
            sign_and_check(h, private, public, &mut mech(*kind, &mut []), b"a message");
        }
        sign_and_check(h, private, public, &mut mech(CKM_ECDSA, &mut []), &[3; 32]);
        ok(C_SignInit(h, &mut mech(CKM_ECDSA, &mut []), private));
        assert_eq!(C_Sign(h, [1; 67].as_mut_ptr(), 67, [0; 200].as_mut_ptr(), &mut 200), CKR_DATA_LEN_RANGE);

        let (mine, mut my_point) = curve.generate().unwrap();
        let card_point = attr(h, public, CKA_EC_POINT).unwrap();
        let shared = Hash::Sha1.digest(&curve.agree(&mine, objects::bare_point(&card_point)).unwrap());
        let mut p = CK_ECDH1_DERIVE_PARAMS { kdf: 2, ulPublicDataLen: my_point.len() as N, pPublicData: my_point.as_mut_ptr(), ulSharedDataLen: 0, pSharedData: null_mut() };
        let mut t = T(vec![(CKA_CLASS, n(CKO_SECRET_KEY)), (CKA_KEY_TYPE, n(CKK_GENERIC_SECRET))]);
        let (mut raw, mut o) = (t.raw(), 0);
        let mut derive = |p: &mut CK_ECDH1_DERIVE_PARAMS| {
            let mut m = CK_MECHANISM { mechanism: CKM_ECDH1_DERIVE, pParameter: (p as *mut CK_ECDH1_DERIVE_PARAMS).cast(), ulParameterLen: size_of::<CK_ECDH1_DERIVE_PARAMS>() as N };
            C_DeriveKey(h, &mut m, private, raw.as_mut_ptr(), raw.len() as N, &mut o)
        };
        ok(derive(&mut p));
        p.kdf = CKD_NULL;
        assert_eq!(derive(&mut p), CKR_TEMPLATE_INCONSISTENT);
        assert_eq!(attr(h, o, CKA_VALUE).unwrap(), shared);
        ok(C_DestroyObject(h, private));
    }
    // Nothing is left behind: the card's own two pairs and certificates.
    ok(C_CloseSession(h));
    let h = open(CKF_SERIAL_SESSION);
    assert_eq!(find(h, vec![]).len(), 4);
    ok(C_CloseSession(h));
}

unsafe fn temporary_keys() {
    let h = open(CKF_SERIAL_SESSION);
    // Digests, whole and in pieces.
    for (kind, hash) in DIGESTS {
        ok(C_DigestInit(h, &mut mech(kind, &mut [])));
        assert_eq!(run(C_Digest, h, b"some text").unwrap(), hash.digest(b"some text"));
    }
    ok(C_DigestInit(h, &mut mech(CKM_SHA256, &mut [])));
    assert_eq!(C_DigestKey(h, 1), CKR_KEY_INDIGESTIBLE);
    ok(C_DigestUpdate(h, b"some ".as_ptr() as Buf, 5));
    ok(C_DigestUpdate(h, b"text".as_ptr() as Buf, 4));
    let mut out = [0u8; 32];
    ok(C_DigestFinal(h, out.as_mut_ptr(), &mut 32));
    assert_eq!(out[..], Hash::Sha256.digest(b"some text"));

    let make = |kind, list: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>| {
        let mut t = T(list);
        let (mut raw, mut o) = (t.raw(), 0);
        let r = C_GenerateKey(h, &mut mech(kind, &mut []), raw.as_mut_ptr(), raw.len() as N, &mut o);
        if r == CKR_OK { Ok(o) } else { Err(r) }
    };
    assert_eq!(make(CKM_AES_KEY_GEN, vec![]), Err(CKR_TEMPLATE_INCOMPLETE));
    assert_eq!(make(CKM_AES_KEY_GEN, vec![(CKA_VALUE_LEN, n(17))]), Err(CKR_TEMPLATE_INCONSISTENT));
    assert_eq!(make(CKM_RSA_PKCS, vec![]), Err(CKR_MECHANISM_INVALID));
    let des = make(CKM_DES3_KEY_GEN, vec![]).unwrap();
    let value = attr(h, des, CKA_VALUE).unwrap();
    assert!(value.len() == 24 && value.iter().all(|b| b.count_ones() % 2 == 1));
    let hidden = make(CKM_GENERIC_SECRET_KEY_GEN, vec![(CKA_VALUE_LEN, n(20)), (CKA_SENSITIVE, vec![1])]).unwrap();
    assert_eq!(attr(h, hidden, CKA_VALUE), Err(CKR_ATTRIBUTE_SENSITIVE));
    let aes = make(CKM_AES_KEY_GEN, vec![(CKA_VALUE_LEN, n(32))]).unwrap();
    assert!(aes & 0x8000_0000 == 0);

    let text = [6u8; 48];
    for (kind, key, iv) in [
        (CKM_AES_ECB, aes, 0),
        (CKM_AES_CBC, aes, 16),
        (CKM_AES_CBC_PAD, aes, 16),
        (CKM_DES3_ECB, des, 0),
        (CKM_DES3_CBC, des, 8),
    ] {
        let mut iv = vec![2u8; iv];
        let mut m = mech(kind, &mut iv);
        ok(C_EncryptInit(h, &mut m, key));
        let sealed = run(C_Encrypt, h, &text).unwrap();
        ok(C_DecryptInit(h, &mut m, key));
        assert_eq!(run(C_Decrypt, h, &sealed).unwrap(), text);
        // In pieces, with room for exactly what each piece gives.
        ok(C_EncryptInit(h, &mut m, key));
        let mut pieces = Vec::new();
        for p in text.chunks(11) {
            pieces.extend(run(C_EncryptUpdate, h, p).unwrap_or_else(|e| {
                // Too little room can't happen when a piece gives nothing yet.
                assert_eq!(e, CKR_OK);
                vec![]
            }));
        }
        let (mut last, mut len) = ([0u8; 16], 16);
        ok(C_EncryptFinal(h, last.as_mut_ptr(), &mut len));
        pieces.extend(&last[..len as usize]);
        assert_eq!(pieces, sealed);
    }
    assert_eq!(C_EncryptInit(h, &mut mech(CKM_AES_CBC, &mut []), aes), CKR_MECHANISM_PARAM_INVALID);
    assert_eq!(C_EncryptInit(h, &mut mech(CKM_AES_ECB, &mut []), des), CKR_KEY_TYPE_INCONSISTENT);
    // Temporary objects end with their session.
    ok(C_CloseSession(h));
    let h = open(CKF_SERIAL_SESSION);
    assert!(find(h, vec![(CKA_CLASS, n(CKO_SECRET_KEY))]).is_empty());
    ok(C_CloseSession(h));
}

unsafe fn admin() {
    let slot = practice_slot();
    let h = open(RW);
    for _ in 0..3 {
        assert_eq!(login(h, "0001"), CKR_PIN_INCORRECT);
    }
    assert_eq!(login(h, "1234"), CKR_PIN_LOCKED);
    let mut t = CK_TOKEN_INFO::default();
    ok(C_GetTokenInfo(slot, &mut t));
    assert_ne!(t.flags & CKF_USER_PIN_LOCKED, 0);
    let so = |h, pin: &[u8]| C_Login(h, CKU_SO, pin.as_ptr() as Buf, pin.len() as N);
    assert_eq!(so(h, b"1234"), CKR_PIN_INCORRECT);
    assert_eq!(so(h, &[b'1'; 48]), CKR_PIN_INCORRECT);
    ok(so(h, &SO_PIN));
    let mut x = 0;
    assert_eq!(C_OpenSession(slot, CKF_SERIAL_SESSION, null_mut(), None, &mut x), CKR_SESSION_READ_WRITE_SO_EXISTS);
    assert_eq!(login(h, "1234"), CKR_USER_ANOTHER_ALREADY_LOGGED_IN);
    ok(C_InitPIN(h, b"2468".as_ptr() as Buf, 4));
    let new = [b'a'; 48];
    assert_eq!(C_SetPIN(h, SO_PIN.as_ptr() as Buf, 48, new.as_ptr() as Buf, 10), CKR_PIN_LEN_RANGE);
    ok(C_SetPIN(h, SO_PIN.as_ptr() as Buf, 48, new.as_ptr() as Buf, 48));
    ok(C_Logout(h));
    ok(login(h, "2468"));
    let label = *b"Fresh card                      ";
    assert_eq!(C_InitToken(slot, new.as_ptr() as Buf, 48, label.as_ptr() as Buf), CKR_SESSION_EXISTS);
    ok(C_CloseSession(h));
    assert_eq!(C_InitToken(slot, SO_PIN.as_ptr() as Buf, 48, label.as_ptr() as Buf), CKR_PIN_INCORRECT);
    ok(C_InitToken(slot, new.as_ptr() as Buf, 48, label.as_ptr() as Buf));
    ok(C_GetTokenInfo(slot, &mut t));
    assert_eq!(t.label, label);
    let h = open(RW);
    assert!(find(h, vec![]).is_empty());
    ok(login(h, "0000"));
}

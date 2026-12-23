//! Plays the part of Windows: opens the driver on the practice card and calls
//! its functions through the list, with Windows' own structures and callbacks.

use super::*;
use bridge_core::card::KeySlot;
use bridge_core::crypto::{self, Hash};
use bridge_core::ec::Curve;
use bridge_core::practice::{self, PracticeState, VirtualCard, ADMIN_KEY};
use bridge_core::store::Settings;
use std::mem::{offset_of, zeroed};
use std::ptr::null;
use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};
use std::sync::Mutex;

pub const HANDLE: usize = 0x7E57;
pub static CARD: Mutex<Option<VirtualCard>> = Mutex::new(None);

// ---- Windows' side: memory and filling ----

static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe extern "system" fn alloc(n: usize) -> *mut c_void {
    LIVE.fetch_add(1, SeqCst);
    let mut v = vec![0usize; n.div_ceil(size_of::<usize>()) + 1];
    v[0] = v.len();
    Box::leak(v.into_boxed_slice()).as_mut_ptr().add(1).cast()
}

unsafe extern "system" fn realloc(_: *mut c_void, _: usize) -> *mut c_void {
    unreachable!()
}

unsafe extern "system" fn free(p: *mut c_void) {
    LIVE.fetch_sub(1, SeqCst);
    let start = p.cast::<usize>().sub(1);
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(start, *start)));
}

unsafe fn made(d: &[u8]) -> Bytes {
    let p: Bytes = alloc(d.len()).cast();
    std::ptr::copy_nonoverlapping(d.as_ptr(), p, d.len());
    p
}

unsafe fn taken(p: Bytes, len: D) -> Vec<u8> {
    let d = std::slice::from_raw_parts(p, len as usize).to_vec();
    free(p.cast());
    d
}

fn back(d: &[u8]) -> Vec<u8> {
    d.iter().rev().copied().collect()
}

unsafe extern "system" fn pad(i: *mut SigningInfo, width: D, len: *mut D, out: *mut Bytes) -> D {
    let digest = std::slice::from_raw_parts((*i).data, (*i).data_len as usize);
    let block = crypto::sign_block_pad(&crypto::digest_info(Hash::Sha256, digest), width as usize).unwrap();
    *len = block.len() as D;
    *out = made(&back(&block));
    0
}

unsafe extern "system" fn unpad(i: *mut DecryptInfo, len: *mut D, out: *mut Bytes) -> D {
    let block = back(std::slice::from_raw_parts((*i).data, (*i).data_len as usize));
    let Ok(plain) = crypto::secret_block_open(&block) else { return 1 };
    *len = plain.len() as D;
    *out = made(&plain);
    0
}

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

const ATR: [u8; 9] = [0x3B, 1, 2, 3, 4, 5, 6, 7, 8];

struct Windows {
    d: Box<CardData>,
    name: Vec<u16>,
}

impl Windows {
    unsafe fn new(version: D) -> Self {
        let mut me = Windows { d: Box::new(zeroed()), name: w("Test card") };
        me.d.version = version;
        (me.d.atr, me.d.atr_len) = (ATR.as_ptr(), ATR.len() as D);
        me.d.card_name = me.name.as_ptr();
        me.d.alloc = Some(alloc);
        me.d.realloc = Some(realloc);
        me.d.free = Some(free);
        me.d.pad = Some(pad);
        me.d.unpad = Some(unpad);
        me.d.card = HANDLE;
        me
    }

    unsafe fn open(version: D) -> Self {
        let mut me = Self::new(version);
        assert_eq!(CardAcquireContext(me.p(), 0), 0);
        me
    }

    fn p(&mut self) -> C {
        &mut *self.d
    }

    unsafe fn read(&mut self, dir: Option<&str>, file: &str) -> Result<Vec<u8>, D> {
        let (dir, file) = (dir.map(|d| format!("{d}\0")), format!("{file}\0"));
        let (mut out, mut len) = (null_mut(), 0);
        let dir = dir.as_ref().map_or(null(), |d| d.as_ptr());
        match self.d.read_file.unwrap()(self.p(), dir, file.as_ptr(), 0, &mut out, &mut len) {
            0 => Ok(taken(out, len)),
            e => Err(e),
        }
    }

    unsafe fn write(&mut self, dir: &str, file: &str, d: &[u8]) -> D {
        let (dir, file, mut d) = (format!("{dir}\0"), format!("{file}\0"), d.to_vec());
        self.d.write_file.unwrap()(self.p(), dir.as_ptr(), file.as_ptr(), 0, d.as_mut_ptr(), d.len() as D)
    }

    unsafe fn list(&mut self, dir: &str) -> Vec<String> {
        let dir = format!("{dir}\0");
        let (mut out, mut len) = (null_mut(), 0);
        assert_eq!(self.d.enum_files.unwrap()(self.p(), dir.as_ptr(), &mut out, &mut len, 0), 0);
        let d = String::from_utf8(taken(out, len)).unwrap();
        assert!(d.ends_with("\0\0"));
        d.trim_end_matches('\0').split('\0').map(String::from).collect()
    }

    unsafe fn pin(&mut self, pin: &str, tries: &mut D) -> D {
        let (user, mut pin) = (w("user"), pin.as_bytes().to_vec());
        self.d.authenticate_pin.unwrap()(self.p(), user.as_ptr(), pin.as_mut_ptr(), pin.len() as D, tries)
    }

    unsafe fn get(&mut self, name: &str, flags: D) -> Result<Vec<u8>, D> {
        let (mut out, mut len) = ([0u8; 64], 0);
        match self.d.get_property.unwrap()(self.p(), w(name).as_ptr(), out.as_mut_ptr(), 64, &mut len, flags) {
            0 => Ok(out[..len as usize].to_vec()),
            e => Err(e),
        }
    }

    unsafe fn set(&mut self, name: &str, flags: D, d: &[u8]) -> D {
        let mut d = d.to_vec();
        self.d.set_property.unwrap()(self.p(), w(name).as_ptr(), d.as_mut_ptr(), d.len() as D, flags)
    }

    /// The keys in a container: (signing in, documents).
    unsafe fn keys(&mut self, index: u8) -> Result<(Vec<u8>, Vec<u8>), D> {
        let mut i: ContainerInfo = zeroed();
        i.version = 1;
        match self.d.get_container_info.unwrap()(self.p(), index, 0, &mut i) {
            0 => {
                let mut all = [(i.kx, i.kx_len), (i.sig, i.sig_len)].map(|(p, n)| if n == 0 { vec![] } else { taken(p, n) });
                Ok((std::mem::take(&mut all[0]), std::mem::take(&mut all[1])))
            }
            e => Err(e),
        }
    }

    unsafe fn sign(&mut self, container: u8, key_spec: D, digest: &[u8], flags: D) -> Result<Vec<u8>, D> {
        let mut digest = digest.to_vec();
        let mut i: SigningInfo = zeroed();
        (i.version, i.container, i.key_spec, i.flags, i.hash) = (1, container, key_spec, flags, 0x800C);
        (i.data, i.data_len) = (digest.as_mut_ptr(), digest.len() as D);
        match self.d.sign_data.unwrap()(self.p(), &mut i) {
            0 if flags != 0 => Ok(vec![0; i.signed_len as usize]),
            0 => Ok(taken(i.signed, i.signed_len)),
            e => Err(e),
        }
    }

    unsafe fn question(&mut self) -> Vec<u8> {
        let (mut out, mut len) = (null_mut(), 0);
        assert_eq!(self.d.get_challenge.unwrap()(self.p(), &mut out, &mut len), 0);
        taken(out, len)
    }

    unsafe fn admin(&mut self, key: &[u8]) -> (D, D) {
        let mut r = crypto::answer_challenge(key, &self.question()).unwrap();
        let mut tries = 99;
        (self.d.authenticate_challenge.unwrap()(self.p(), r.as_mut_ptr(), r.len() as D, &mut tries), tries)
    }
}

/// The modulus and exponent out of a key in Windows' form, highest byte first.
fn rsa_numbers(blob: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(&blob[8..12], b"RSA1");
    assert_eq!(word(blob, 12).unwrap() as usize, (blob.len() - 20) * 8);
    (back(&blob[20..]), back(&blob[16..19]))
}

fn rsa_signed(blob: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    let (n, e) = rsa_numbers(blob);
    let block = crypto::rsa_public_raw(&n, &e, &back(sig)).unwrap();
    block == crypto::sign_block_pad(&crypto::digest_info(Hash::Sha256, digest), n.len()).unwrap()
}

/// One long story, because the practice card and settings are shared.
#[test]
fn windows_uses_every_function() {
    let home = std::env::temp_dir().join(format!("card-bridge-driver-test-{}", std::process::id()));
    std::env::set_var("CARD_BRIDGE_HOME", &home);
    std::env::set_var(bridge_core::readers::PRACTICE_ONLY, "1");
    *CARD.lock().unwrap() = Some(VirtualCard::new(PracticeState::create().unwrap()));
    unsafe {
        opening();
        let mut s = Windows::open(7);
        reading_and_signing(&mut s);
        writing(&mut s);
        making_keys(&mut s);
        properties(&mut s);
        admin(&mut s);
        two_keys_in_one();
        assert_eq!(s.d.delete_context.unwrap()(s.p()), 0);
        assert!(s.d.sign_data.is_none() && s.d.own.is_null());
    }
    // Whatever the driver took from Windows' memory was given back.
    assert_eq!(LIVE.load(SeqCst), 0);
    let _ = std::fs::remove_dir_all(home);
}

unsafe fn opening() {
    assert_eq!(CardAcquireContext(null_mut(), 0), BAD_PARAMETER.0);
    let try_with = |change: &dyn Fn(&mut CardData), flags| {
        let mut s = Windows::new(7);
        change(&mut s.d);
        let r = CardAcquireContext(s.p(), flags);
        if r == 0 {
            s.d.delete_context.unwrap()(s.p());
        }
        r
    };
    assert_eq!(try_with(&|_| {}, 0), 0);
    assert_eq!(try_with(&|_| {}, 1), 0);
    assert_eq!(try_with(&|_| {}, 2), BAD_PARAMETER.0);
    assert_eq!(try_with(&|d| d.version = 6, 1), BAD_PARAMETER.0);
    assert_eq!(try_with(&|d| d.version = 3, 0), WRONG_VERSION.0);
    assert_eq!(try_with(&|d| d.alloc = None, 0), BAD_PARAMETER.0);
    assert_eq!(try_with(&|d| d.atr_len = 6, 0), BAD_PARAMETER.0);
    assert_eq!(try_with(&|d| d.atr = [0u8; 9].as_ptr(), 0), UNKNOWN_CARD.0);
    assert_eq!(try_with(&|d| d.card = 0, 0), BAD_HANDLE.0);

    // Older versions get fewer functions, and nothing is written past them.
    let mut s = Windows::open(4);
    assert!(s.d.sign_data.is_some() && s.d.derive_key.is_none() && s.d.get_property.is_none());
    s.d.delete_context.unwrap()(s.p());
    let mut s = Windows::open(6);
    assert!(s.d.set_property.is_some() && s.d.create_container_ex.is_none());
    s.d.delete_context.unwrap()(s.p());
    let mut s = Windows::open(99);
    assert!(s.d.version == 7 && s.d.create_container_ex.is_some());
    assert_eq!(s.d.destroy_key.unwrap()(s.p(), 0), UNSUPPORTED.0);
    s.d.delete_context.unwrap()(s.p());
}

unsafe fn reading_and_signing(s: &mut Windows) {
    assert_eq!(s.list(""), ["cardid", "cardapps", "cardcf"]);
    assert_eq!(s.list("MSCP"), ["cmapfile", "kxc00", "ksc01"]);
    assert_eq!(s.read(None, "cardid").unwrap().len(), 16);
    assert_eq!(s.read(Some("mscp"), "cmapfile").unwrap().len(), 86 * 2);
    assert_eq!(s.read(Some("mscp"), "nothing"), Err(NO_FILE.0));
    assert_eq!(s.read(Some("nowhere"), "x"), Err(0x8010_0023));
    let mut i = FileInfo { version: 1, size: 0, access: 0 };
    assert_eq!(s.d.get_file_info.unwrap()(s.p(), c"mscp".as_ptr().cast(), c"cmapfile".as_ptr().cast(), &mut i), 0);
    assert_eq!((i.size, i.access), (172, 1));
    i.version = 2;
    assert_eq!(s.d.get_file_info.unwrap()(s.p(), c"mscp".as_ptr().cast(), c"cmapfile".as_ptr().cast(), &mut i), WRONG_VERSION.0);

    let ((kx, none), (none2, sig)) = (s.keys(0).unwrap(), s.keys(1).unwrap());
    assert!(none.is_empty() && none2.is_empty());
    assert_eq!((word(&kx, 4).unwrap(), word(&sig, 4).unwrap()), (0xA400, 0x2400));
    assert_eq!(s.keys(7), Err(NO_CONTAINER.0));

    // Signing needs the PIN, and what comes out passes the public key.
    let digest = Hash::Sha256.digest(b"hello");
    assert_eq!(s.sign(0, 1, &digest, 0), Err(NOT_LOGGED_IN.0));
    let mut tries = 99;
    assert_eq!((s.pin("9999", &mut tries), tries), (WRONG_PIN.0, 2));
    assert_eq!(s.pin("1234\0", &mut tries), WRONG_PIN.0);
    assert_eq!(s.pin("", &mut tries), BAD_PARAMETER.0);
    assert_eq!(s.pin(practice::START_PIN, &mut tries), 0);
    let made = s.sign(0, 1, &digest, 0).unwrap();
    assert!(rsa_signed(&kx, &digest, &made));
    let made = s.sign(1, 2, &digest, 0).unwrap();
    assert!(rsa_signed(&sig, &digest, &made) && !rsa_signed(&kx, &digest, &made));
    assert_eq!(s.sign(0, 1, &digest, 0x2000_0000).unwrap().len(), 256);
    assert_eq!(s.sign(0, 9, &digest, 0), Err(BAD_PARAMETER.0));
    assert_eq!(s.sign(0, 1, &digest, 2), Err(BAD_PARAMETER.0));
    assert_eq!(s.sign(5, 1, &digest, 0), Err(NO_CONTAINER.0));

    // Decrypting, with Windows taking the filling off (7) or not (6).
    let (n, e) = rsa_numbers(&kx);
    let secret = crypto::rsa_public_raw(&n, &e, &crypto::secret_block_pad(b"session key", 256).unwrap()).unwrap();
    let mut data = back(&secret);
    let mut i: DecryptInfo = zeroed();
    (i.version, i.key_spec, i.data, i.data_len) = (2, 1, data.as_mut_ptr(), 256);
    assert_eq!(s.d.rsa_decrypt.unwrap()(s.p(), &mut i), 0);
    assert_eq!(&data[..i.data_len as usize], b"session key");
    let mut old = Windows::open(6);
    let mut data = back(&secret);
    (i.version, i.data, i.data_len) = (1, data.as_mut_ptr(), 100);
    assert_eq!(old.d.rsa_decrypt.unwrap()(old.p(), &mut i), SHORT_DATA.0);
    i.data_len = 256;
    assert_eq!(old.d.rsa_decrypt.unwrap()(old.p(), &mut i), 0);
    assert!(back(&data).ends_with(b"\0session key"));
    old.d.delete_context.unwrap()(old.p());
}

unsafe fn writing(s: &mut Windows) {
    let create = |s: &mut Windows, dir: &std::ffi::CStr, file: &std::ffi::CStr, size, access| {
        s.d.create_file.unwrap()(s.p(), dir.as_ptr().cast(), file.as_ptr().cast(), size, access)
    };
    assert_eq!(create(s, c"mscp", c"Note", 4, 1), 0);
    assert_eq!(create(s, c"mscp", c"note", 4, 1), EXISTS.0);
    assert_eq!(create(s, c"mscp", c"not:good", 4, 1), BAD_PARAMETER.0);
    assert_eq!(create(s, c"mscp", c"toolong99", 4, 1), BAD_PARAMETER.0);
    assert_eq!(create(s, c"mscp", c"x", 4, 7), BAD_PARAMETER.0);
    assert_eq!(create(s, c"mscp", c"x", 0xFFFF, 1), BAD_PARAMETER.0);
    assert_eq!(s.write("mscp", "note", &[7; 500]), 0);
    assert_eq!(s.read(Some("mscp"), "NOTE").unwrap(), [7; 500]);
    assert_eq!(s.d.create_directory.unwrap()(s.p(), c"extra".as_ptr().cast(), 1), 0);
    assert_eq!(s.d.create_directory.unwrap()(s.p(), c"extra".as_ptr().cast(), 1), EXISTS.0);

    // Deleting is off until the person allows it.
    let delete = |s: &mut Windows| s.d.delete_file.unwrap()(s.p(), c"mscp".as_ptr().cast(), c"note".as_ptr().cast(), 0);
    assert_eq!(delete(s), NOT_ALLOWED.0);
    assert_eq!(s.d.delete_container.unwrap()(s.p(), 0, 0), NOT_ALLOWED.0);
    assert_eq!(s.d.delete_directory.unwrap()(s.p(), c"extra".as_ptr().cast()), NOT_ALLOWED.0);
    Settings { allow_deleting: true, ..Settings::load() }.save().unwrap();
    assert_eq!(delete(s), 0);
    assert_eq!(delete(s), NO_FILE.0);
    assert_eq!(s.d.delete_directory.unwrap()(s.p(), c"extra".as_ptr().cast()), 0);

    // A certificate Windows writes shows up for the other interface too.
    let cert = s.read(Some("mscp"), "kxc00").unwrap();
    assert_eq!(s.d.delete_file.unwrap()(s.p(), c"mscp".as_ptr().cast(), c"kxc00".as_ptr().cast(), 0), 0);
    let listed = || on_card(HANDLE, |c| Ok(c.record(0x8007)?)).ok();
    assert!(listed().is_none());
    assert_eq!(create(s, c"mscp", c"kxc00", cert.len() as D, 1), 0);
    assert_eq!(s.write("mscp", "kxc00", &cert), 0);
    let r = listed().unwrap();
    assert_eq!(r.label, b"Practice Person (Signing in)");
    assert_eq!(r.id, on_card(HANDLE, |c| Ok(c.record(0x8005)?)).unwrap().id);
    assert_eq!(on_card(HANDLE, |c| Ok(c.certificates()?)).unwrap().len(), 2);
}

unsafe fn making_keys(s: &mut Windows) {
    let make = |s: &mut Windows, index, how, kind, bits, data: Bytes| s.d.create_container.unwrap()(s.p(), index, how, kind, bits, data);
    let sizes = |s: &mut Windows, kind| {
        let mut k = KeySizes { version: 1, least: 0, usual: 0, most: 0, step: 9 };
        let r = s.d.query_key_sizes.unwrap()(s.p(), kind, 0, &mut k);
        if r == 0 { Ok((k.least, k.usual, k.most, k.step)) } else { Err(r) }
    };
    assert_eq!(sizes(s, 1), Ok((2048, 2048, 2048, 0)));
    assert_eq!(sizes(s, 4), Ok((384, 384, 384, 1)));
    assert_eq!((sizes(s, 3), sizes(s, 9)), (Err(UNSUPPORTED.0), Err(BAD_PARAMETER.0)));

    let digest = Hash::Sha256.digest(b"made here");
    assert_eq!(make(s, 5, 1, 2, 2048, null_mut()), 0);
    let (_, public) = s.keys(5).unwrap();
    let sig = s.sign(5, 2, &digest, 0).unwrap();
    assert!(rsa_signed(&public, &digest, &sig));
    assert_eq!(make(s, 6, 1, 2, 1000, null_mut()), UNSUPPORTED.0);
    assert_eq!(make(s, 6, 1, 3, 256, null_mut()), UNSUPPORTED.0);
    assert_eq!(make(s, 6, 2, 1, 2048, null_mut()), BAD_PARAMETER.0);

    // A key pair brought in, in Windows' form.
    let k = practice::rsa_parts(&practice::new_rsa(2048).unwrap()).unwrap();
    let mut blob = vec![7, 2, 0, 0, 0, 0xA4, 0, 0];
    blob.extend(b"RSA2");
    blob.extend(words(&[2048, 65537]));
    for (part, len) in [(&k.n, 256), (&k.p, 128), (&k.q, 128), (&k.dp, 128), (&k.dq, 128), (&k.qinv, 128), (&k.d, 256)] {
        let mut part = back(part);
        part.resize(len, 0);
        blob.extend(part);
    }
    assert_eq!(make(s, 6, 2, 1, 2048, blob.as_mut_ptr()), 0);
    let (public, _) = s.keys(6).unwrap();
    assert_eq!(rsa_numbers(&public).0, k.n);
    let sig = s.sign(6, 1, &digest, 0).unwrap();
    assert!(rsa_signed(&public, &digest, &sig));

    // P-384: signing with one made on the card and one brought in.
    let point = |blob: &[u8]| [&[4], &blob[8..]].concat();
    assert_eq!(make(s, 7, 1, 4, 384, null_mut()), 0);
    let (_, public) = s.keys(7).unwrap();
    assert_eq!(&public[..8], b"ECS3\x30\0\0\0");
    let sig = s.sign(7, 4, &digest, 0).unwrap();
    assert!(Curve::P384.verify(&point(&public), &digest, &sig));
    assert_eq!(s.sign(7, 4, &digest, 0x2000_0000).unwrap().len(), 96);
    let (secret, q) = Curve::P384.generate().unwrap();
    let mut blob = [&b"ECK4\x30\0\0\0"[..], &q[1..], &secret].concat();
    assert_eq!(make(s, 8, 2, 7, 384, blob.as_mut_ptr()), 0);
    let (public, _) = s.keys(8).unwrap();
    assert_eq!(public, [&b"ECK3\x30\0\0\0"[..], &q[1..]].concat());

    // Agreeing on a secret; the card gives out only a digest of it.
    let (mine, my_point) = Curve::P384.generate().unwrap();
    let mut theirs = [&b"ECK3\x30\0\0\0"[..], &my_point[1..]].concat();
    let mut i: AgreementInfo = zeroed();
    (i.version, i.container, i.key, i.key_len) = (2, 8, theirs.as_mut_ptr(), theirs.len() as D);
    assert_eq!(s.d.construct_agreement.unwrap()(s.p(), &mut i), 0);
    let shared = Curve::P384.agree(&mine, &q).unwrap();
    let (sha, before) = (w("SHA256"), *b"before");
    // A cipher with an empty setting (05 00), which the original leaves out.
    let after = [0x30u8, 7, 0x30, 5, 6, 1, 9, 5, 0];
    let list = [
        Parameter { len: 14, kind: 0, data: sha.as_ptr().cast() },
        Parameter { len: 6, kind: 1, data: before.as_ptr().cast() },
        Parameter { len: 9, kind: 2, data: after.as_ptr().cast() },
    ];
    let list = ParameterList { version: 0, count: 3, list: list.as_ptr() };
    let derive = |s: &mut Windows, function: &str, list: *const ParameterList, flags| {
        let function = w(function);
        let mut i: DeriveInfo = zeroed();
        (i.version, i.flags, i.function, i.parameters) = (2, flags, function.as_ptr(), list);
        match s.d.derive_key.unwrap()(s.p(), &mut i) {
            0 if flags != 0 => Ok(vec![0; i.key_len as usize]),
            0 => Ok(taken(i.key, i.key_len)),
            e => Err(e),
        }
    };
    let expected = Hash::Sha256.digest(&[&before[..], &shared, &[0x30, 5, 0x30, 3, 6, 1, 9]].concat());
    assert_eq!(derive(s, "HASH", &list, 0).unwrap(), expected);
    assert_eq!(derive(s, "HASH", null(), 0).unwrap(), Hash::Sha1.digest(&shared));
    assert_eq!(derive(s, "HASH", null(), 0x2000_0000).unwrap().len(), 20);
    assert_eq!(derive(s, "TLS_PRF", null(), 0), Err(UNSUPPORTED.0));
    assert_eq!(derive(s, "OTHER", null(), 0), Err(BAD_PARAMETER.0));
    assert_eq!(s.d.destroy_agreement.unwrap()(s.p(), 0, 0), 0);
    assert!(derive(s, "HASH", null(), 0).is_err());

    // A key behind another PIN stays shut when only the user has logged in.
    let mut len = 0;
    let mut pin = [0u8; 4];
    assert_eq!(s.d.create_container_ex.unwrap()(s.p(), 9, 1, 4, 384, null_mut(), 8), BAD_PARAMETER.0);
    assert_eq!(s.d.create_container_ex.unwrap()(s.p(), 9, 1, 4, 384, null_mut(), 3), 0);
    let get = s.d.get_container_property.unwrap();
    assert_eq!(get(s.p(), 9, w("PIN Identifier").as_ptr(), pin.as_mut_ptr(), 4, &mut len, 0), 0);
    assert_eq!((pin, len), ([3, 0, 0, 0], 4));
    assert_eq!(s.sign(9, 4, &digest, 0), Err(NOT_LOGGED_IN.0));
    pin[0] = 1;
    assert_eq!(s.d.set_container_property.unwrap()(s.p(), 9, w("PIN Identifier").as_ptr(), pin.as_mut_ptr(), 4, 0), 0);
    assert_eq!(s.sign(9, 4, &digest, 0).unwrap().len(), 96);

    for index in 5..=9 {
        assert_eq!(s.d.delete_container.unwrap()(s.p(), index, 0), 0);
        assert_eq!(s.keys(index), Err(NO_CONTAINER.0));
    }
    assert!(on_card(HANDLE, |c| Ok(c.index()?.unwrap().len())).unwrap() == 6);
}

unsafe fn properties(s: &mut Windows) {
    let n = |v: D| Ok(v.to_le_bytes().to_vec());
    assert_eq!(s.get("Read Only Mode", 0), n(0));
    assert_eq!(s.get("Cache Mode", 0), n(2));
    assert_eq!(s.get("Supports Windows x.509 Enrollment", 0), n(1));
    assert_eq!(s.get("PIN List", 0), n(0b110));
    assert_eq!(s.get("Authenticated State", 0), n(0b10));
    assert_eq!(s.get("Capabilities", 0).unwrap(), words(&[0, 0, 1]));
    assert_eq!(s.get("Key Sizes", 1).unwrap(), words(&[0, 2048, 2048, 2048, 0]));
    assert_eq!(s.get("Free Space", 0).unwrap()[8..], [0xFF; 8]);
    assert_eq!(s.get("Card Identifier", 0), s.read(None, "cardid"));
    assert_eq!(s.get("Algorithms", 1).unwrap(), [0; 4]);
    assert_eq!(s.get("Card Serial Number", 0), Err(UNSUPPORTED.0));
    assert_eq!(s.get("Made up", 0), Err(BAD_PARAMETER.0));
    let user = s.get("PIN Information", 1).unwrap();
    assert_eq!(user[..28], words(&[6, 0, 0, 6, 4, 6, 0]));
    let admin = s.get("PIN Information", 2).unwrap();
    assert_eq!(admin[..8], words(&[6, 2]));

    // Changing them takes the admin.
    assert_eq!(s.set("Cache Mode", 0, &[1, 0, 0, 0]), NOT_LOGGED_IN.0);
    assert_eq!(s.admin(&[1; 24]), (WRONG_PIN.0, 2));
    assert_eq!(s.admin(&ADMIN_KEY).0, 0);
    assert_eq!(s.get("Authenticated State", 0), n(0b110));
    assert_eq!(s.set("Cache Mode", 0, &[4, 0, 0, 0]), BAD_PARAMETER.0);
    assert_eq!(s.set("Cache Mode", 0, &[1, 0, 0, 0]), 0);
    assert_eq!(s.get("Cache Mode", 0), n(1));
    assert_eq!(s.set("Card Identifier", 0, &[5; 16]), 0);
    assert_eq!(s.read(None, "cardid").unwrap(), [5; 16]);
    let mut changed = user.clone();
    changed[35] = 9;
    assert_eq!(s.set("PIN Information", 1, &changed), 0);
    assert_eq!(s.get("PIN Information", 1).unwrap(), changed);
    changed[0] = 5;
    assert_eq!(s.set("PIN Information", 1, &changed), WRONG_VERSION.0);
    assert_eq!(s.set("PIN List", 0, &[0; 4]), UNSUPPORTED.0);
    assert_eq!(s.d.deauthenticate.unwrap()(s.p(), w("admin").as_ptr(), 0), 0);
    assert_eq!(s.get("Authenticated State", 0), n(0b10));
}

unsafe fn admin(s: &mut Windows) {
    let mut tries = 99;
    let change = |s: &mut Windows, old: &str, new: &str, tries: &mut D| {
        let (user, mut old, mut new) = (w("user"), old.as_bytes().to_vec(), new.as_bytes().to_vec());
        s.d.change_authenticator.unwrap()(s.p(), user.as_ptr(), old.as_mut_ptr(), old.len() as D, new.as_mut_ptr(), new.len() as D, 0, 2, tries)
    };
    assert_eq!(change(s, "1234", "5678", &mut tries), 0);
    assert_eq!((change(s, "1234", "1111", &mut tries), tries), (WRONG_PIN.0, 2));
    s.pin("0", &mut tries);
    assert_eq!((s.pin("0", &mut tries), tries), (WRONG_PIN.0, 0));
    assert_eq!(s.pin("5678", &mut tries), PIN_LOCKED.0);

    // The admin unlocks it, and is logged out again right after.
    let unlock = |s: &mut Windows, key: &[u8], pin: &str| {
        let (user, mut pin) = (w("user"), pin.as_bytes().to_vec());
        let mut r = crypto::answer_challenge(key, &s.question()).unwrap();
        s.d.unblock_pin.unwrap()(s.p(), user.as_ptr(), r.as_mut_ptr(), r.len() as D, pin.as_mut_ptr(), pin.len() as D, 0, 1)
    };
    assert_eq!(unlock(s, &ADMIN_KEY, "123456789"), WRONG_PIN.0);
    assert_eq!(unlock(s, &ADMIN_KEY, "4321"), 0);
    assert_eq!(s.set("Cache Mode", 0, &[1, 0, 0, 0]), NOT_LOGGED_IN.0);
    assert_eq!(s.pin("4321", &mut tries), 0);

    // The numbered versions do the same.
    let ex = s.d.change_authenticator_ex.unwrap();
    let ask = |s: &mut Windows, pin| {
        let (mut out, mut len) = (null_mut(), 0);
        match s.d.get_challenge_ex.unwrap()(s.p(), pin, &mut out, &mut len, 0) {
            0 => Ok(crypto::answer_challenge(&ADMIN_KEY, &taken(out, len)).unwrap()),
            e => Err(e),
        }
    };
    assert_eq!(ask(s, 1), Err(BAD_PARAMETER.0));
    let mut r = ask(s, 2).unwrap();
    let mut new = *b"2468";
    assert_eq!(ex(s.p(), 1, 2, r.as_mut_ptr(), 8, 1, new.as_mut_ptr(), 4, 0, &mut tries), r_len_error(&r));
    let mut r = ask(s, 2).unwrap();
    assert_eq!(ex(s.p(), 1, 2, r.as_mut_ptr(), r.len() as D, 1, new.as_mut_ptr(), 4, 0, &mut tries), 0);
    let mut newer = *b"1234";
    assert_eq!(ex(s.p(), 2, 1, new.as_mut_ptr(), 4, 1, newer.as_mut_ptr(), 4, 0, &mut tries), 0);
    assert_eq!(ex(s.p(), 1, 1, newer.as_mut_ptr(), 4, 1, new.as_mut_ptr(), 4, 0, &mut tries), BAD_PARAMETER.0);
    let log_in = |s: &mut Windows, flags, d: &mut [u8]| {
        s.d.authenticate_ex.unwrap()(s.p(), 1, flags, d.as_mut_ptr(), d.len() as D, null_mut(), null_mut(), null_mut())
    };
    assert_eq!(s.d.deauthenticate_ex.unwrap()(s.p(), 2, 0), 0);
    assert_eq!(s.get("Authenticated State", 0).unwrap(), [0; 4]);
    assert_eq!(log_in(s, 0x40, &mut newer), 0);
    assert_eq!(log_in(s, 0x1000_0000, &mut newer), BAD_PARAMETER.0);
    assert_eq!(s.get("Authenticated State", 0).unwrap(), [2, 0, 0, 0]);
}

/// The newest cards ask 16-byte questions, so an 8-byte answer is refused.
fn r_len_error(answer: &[u8]) -> D {
    assert_eq!(answer.len(), 16);
    WRONG_PIN.0
}

/// A card whose only container holds both keys looks like two containers.
unsafe fn two_keys_in_one() {
    on_card(HANDLE, |c| {
        c.verify_pin("1234")?;
        c.delete_keys(1)?;
        c.make_rsa(0, KeySlot::Signature, 2048)?;
        c.add_file("mscp", "ksc00", 10, bridge_core::token::READ_ALL_USER_WRITE)?;
        c.write_named("mscp", "ksc00", b"documents")?;
        c.remove_file("mscp", "ksc01")?;
        let mut map = c.read_named("mscp", "cmapfile")?;
        map.truncate(86);
        map[82..86].copy_from_slice(&[0, 8, 0, 8]);
        Ok(c.write_named("mscp", "cmapfile", &map)?)
    })
    .unwrap();
    let mut s = Windows::open(7);
    let before = on_card(HANDLE, |c| Ok(c.read_named("", "cardcf")?)).unwrap();
    let shown = s.read(None, "cardcf").unwrap();
    assert_eq!(u16::from_le_bytes([shown[2], shown[3]]), u16::from_le_bytes([before[2], before[3]]).wrapping_add(0x111));
    let map = s.read(Some("mscp"), "cmapfile").unwrap();
    let name = |r: &[u8]| {
        let w: Vec<u16> = r[..80].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0).collect();
        String::from_utf16(&w).unwrap()
    };
    assert_eq!(map.len(), 172);
    assert!(name(&map).ends_with("_auth") && name(&map[86..]).ends_with("_sign"));
    assert_eq!((&map[80..86], &map[166..172]), (&[1, 0, 0, 0, 0, 8][..], &[3, 0, 0, 8, 0, 0][..]));
    assert_eq!(s.list("mscp"), ["cmapfile", "kxc00", "ksc01"]);
    assert_eq!(s.read(Some("mscp"), "ksc01").unwrap(), b"documents");
    let ((kx, none), (none2, sig)) = (s.keys(0).unwrap(), s.keys(1).unwrap());
    assert!(none.is_empty() && none2.is_empty() && kx != sig);
    let digest = Hash::Sha256.digest(b"which key?");
    let made = s.sign(1, 2, &digest, 0).unwrap();
    assert!(rsa_signed(&sig, &digest, &made));
    s.d.delete_context.unwrap()(s.p());
}

/// The original is a 32-bit file, so its places are where a 32-bit build of ours
/// would put them. Ours here is 64-bit: numbers take 4 bytes and pointers 8. Both
/// follow from the same order of fields, which is what this checks.
#[test]
fn structures_match_the_originals_places() {
    /// Each field: our place, whether it is a pointer, the original's place.
    fn check(fields: &[(usize, bool, usize)]) {
        let (mut ours, mut theirs) = (0usize, 0usize);
        for (place, pointer, original) in fields {
            let size = if *pointer { size_of::<usize>() } else { 4 };
            ours = ours.next_multiple_of(size);
            assert_eq!((ours, theirs), (*place, *original));
            ours += size;
            theirs += 4;
        }
    }
    macro_rules! places {
        ($t:ty: $($f:ident $k:ident $at:expr),* $(,)?) => {
            check(&[$((offset_of!($t, $f), stringify!($k) == "p", $at)),*])
        };
    }
    places!(CardData: version n 0, atr p 4, atr_len n 8, card_name p 0xC, alloc p 0x10, realloc p 0x14, free p 0x18,
        cache_add p 0x1C, cache_lookup p 0x20, cache_delete p 0x24, cache_context p 0x28, pad p 0x2C,
        card_context p 0x30, card p 0x34, own p 0x38, delete_context p 0x3C, query_capabilities p 0x40,
        delete_container p 0x44, create_container p 0x48, get_container_info p 0x4C, authenticate_pin p 0x50,
        get_challenge p 0x54, authenticate_challenge p 0x58, unblock_pin p 0x5C, change_authenticator p 0x60,
        deauthenticate p 0x64, create_directory p 0x68, delete_directory p 0x6C, unused_3 p 0x70, unused_4 p 0x74,
        create_file p 0x78, read_file p 0x7C, write_file p 0x80, delete_file p 0x84, enum_files p 0x88,
        get_file_info p 0x8C, query_free_space p 0x90, query_key_sizes p 0x94, sign_data p 0x98, rsa_decrypt p 0x9C,
        construct_agreement p 0xA0, derive_key p 0xA4, destroy_agreement p 0xA8, get_agreement p 0xAC,
        get_challenge_ex p 0xB0, authenticate_ex p 0xB4, change_authenticator_ex p 0xB8, deauthenticate_ex p 0xBC,
        get_container_property p 0xC0, set_container_property p 0xC4, get_property p 0xC8, set_property p 0xCC,
        unpad p 0xD0, import_session_key_md p 0xD4, encrypt_data_md p 0xD8, import_session_key p 0xDC,
        get_shared_key_handle p 0xE0, get_algorithm_property p 0xE4, get_key_property p 0xE8, set_key_property p 0xEC,
        destroy_key p 0xF0, process_encrypted_data p 0xF4, create_container_ex p 0xF8);
    places!(SigningInfo: version n 0, container n 4, key_spec n 8, flags n 0xC, hash n 0x10, data p 0x14, data_len n 0x18,
        signed p 0x1C, signed_len n 0x20, padding p 0x24, padding_kind n 0x28);
    places!(DecryptInfo: version n 0, container n 4, key_spec n 8, data p 0xC, data_len n 0x10, padding p 0x14, padding_kind n 0x18);
    places!(ContainerInfo: version n 0, reserved n 4, sig_len n 8, sig p 0xC, kx_len n 0x10, kx p 0x14);
    places!(AgreementInfo: version n 0, container n 4, flags n 8, key_len n 0xC, key p 0x10, reserved p 0x14, reserved_len n 0x18, agreement n 0x1C);
    places!(DeriveInfo: version n 0, flags n 4, function p 8, agreement n 0xC, parameters p 0x10, key p 0x14, key_len n 0x18, algorithm p 0x1C);
    places!(ParameterList: version n 0, count n 4, list p 8);
    places!(Parameter: len n 0, kind n 4, data p 8);
}

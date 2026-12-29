//! The card driver Windows itself loads (a "minidriver", versions 4 to 7), with
//! the same functions, answers and codes as the original's. Programs that use
//! Windows' own certificates reach the card through it.
//!
//! This file fills in Windows' list of functions and looks after memory; the
//! work is in the modules. The logic is tested here against the practice card.
//! It builds for Windows, but Windows has not loaded it yet.
#![allow(clippy::missing_safety_doc, clippy::too_many_arguments)]

mod abi;
mod files;
mod keys;
mod pins;
mod props;
#[cfg(test)]
mod tests;

use abi::*;
use bridge_core::{CardEdge, Error, Transport};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::null_mut;

/// A Windows error code. Zero never appears here.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Code(pub D);
pub type Rv<T = ()> = Result<T, Code>;

pub const NO_MEMORY: Code = Code(8);
pub const EXISTS: Code = Code(0x50);
pub const SMALL_BUFFER: Code = Code(0x7A);
pub const WRONG_VERSION: Code = Code(0x51A);
pub const BAD_HANDLE: Code = Code(0x8010_0003);
pub const BAD_PARAMETER: Code = Code(0x8010_0004);
pub const SHORT_DATA: Code = Code(0x8010_0008);
pub const UNKNOWN_CARD: Code = Code(0x8010_000D);
pub const UNEXPECTED: Code = Code(0x8010_001F);
pub const UNSUPPORTED: Code = Code(0x8010_0022);
pub const NO_FILE: Code = Code(0x8010_0024);
pub const NOT_ALLOWED: Code = Code(0x8010_0027);
pub const NO_ROOM: Code = Code(0x8010_0028);
pub const NO_CONTAINER: Code = Code(0x8010_0030);
pub const NOT_LOGGED_IN: Code = Code(0x8010_006A);
pub const WRONG_PIN: Code = Code(0x8010_006B);
pub const PIN_LOCKED: Code = Code(0x8010_006C);

impl From<Error> for Code {
    fn from(e: Error) -> Self {
        Code(match e {
            Error::WrongPin(_) | Error::PinFormat => return WRONG_PIN,
            Error::PinBlocked => return PIN_LOCKED,
            Error::NoKey => return NO_CONTAINER,
            Error::UnsupportedCard => return UNKNOWN_CARD,
            Error::CardRemoved => 0x8010_0069,
            Error::CardBusy => 0x8010_000B,
            Error::ServiceUnavailable => 0x8010_001D,
            Error::Refused(sw) => match sw {
                0x6982 => return NOT_LOGGED_IN,
                0x6983 => return PIN_LOCKED,
                0x6A81 => return UNSUPPORTED,
                0x6A82 => return NO_FILE,
                0x6A83 => 0x8010_0023,
                0x6A84 => 0x8010_0006,
                0x6A89 => return EXISTS,
                0x6700 | 0x6985 | 0x6986 | 0x6988 | 0x6A86 => 0x8010_0001,
                0x6B80 | 0x6403 => return BAD_PARAMETER,
                0x6400..=0x640F => 0x8010_006E,
                _ => return UNEXPECTED,
            },
            Error::BadData(_) | Error::Save(_) | Error::Reader(_) | Error::Other(_) => return UNEXPECTED,
        })
    }
}

/// What the driver remembers between calls for one card.
#[derive(Default)]
struct Own {
    /// Opened without a card; then only the version 7 helpers may be used.
    no_card: bool,
    /// Whether the card's only container holds two keys (see `files`).
    two_keys: Option<bool>,
}

/// One call from Windows. Reads fields one at a time: for an older version the
/// caller's structure ends before our definition does.
struct Call {
    data: C,
}

impl Call {
    unsafe fn new(data: C) -> Rv<Self> {
        if data.is_null() || (*data).own.is_null() || (*(*data).own.cast::<Own>()).no_card {
            return Err(BAD_PARAMETER);
        }
        Ok(Call { data })
    }

    fn version(&self) -> D {
        unsafe { (*self.data).version }
    }

    fn two_keys(&self) -> Option<bool> {
        unsafe { (*(*self.data).own.cast::<Own>()).two_keys }
    }

    fn remember_two_keys(&self, v: Option<bool>) {
        unsafe { (*(*self.data).own.cast::<Own>()).two_keys = v }
    }

    fn card<R>(&self, work: impl FnOnce(&mut CardEdge) -> Rv<R>) -> Rv<R> {
        on_card(unsafe { (*self.data).card }, work)
    }

    /// Copies an answer into memory the caller frees with its own function.
    unsafe fn give(&self, d: &[u8]) -> Rv<Bytes> {
        let alloc = (*self.data).alloc.ok_or(BAD_PARAMETER)?;
        let p: Bytes = alloc(d.len().max(1)).cast();
        if p.is_null() {
            return Err(NO_MEMORY);
        }
        std::ptr::copy_nonoverlapping(d.as_ptr(), p, d.len());
        Ok(p)
    }

    /// Takes over memory a Windows callback made: copies it, then frees it.
    unsafe fn take(&self, p: Bytes, len: D) -> Rv<Vec<u8>> {
        if p.is_null() {
            return Err(UNEXPECTED);
        }
        let d = std::slice::from_raw_parts(p, len as usize).to_vec();
        if let Some(free) = (*self.data).free {
            free(p.cast());
        }
        Ok(d)
    }
}

/// The card behind a handle Windows already opened. Windows keeps other programs
/// out during a call, so no lock is taken here.
struct Handle {
    card: usize,
    t0: bool,
    failed: D,
}

impl Handle {
    fn new(card: usize) -> Self {
        let (mut names, mut state, mut protocol, mut atr) = (0, 0, 0, 0);
        // SAFETY: every pointer is to a live local, and null buffers are allowed.
        let r = unsafe {
            pcsc_sys::SCardStatus(card as _, null_mut(), &mut names, &mut state, &mut protocol, null_mut(), &mut atr)
        };
        Handle { card, t0: protocol == pcsc_sys::SCARD_PROTOCOL_T0, failed: r as D }
    }
}

impl Transport for Handle {
    fn transmit(&mut self, apdu: &[u8]) -> bridge_core::Result<Vec<u8>> {
        let mut reply = vec![0u8; 2048];
        let mut len = reply.len() as pcsc_sys::DWORD;
        // SAFETY: both buffers are live and their true lengths are passed.
        self.failed = unsafe {
            let how = if self.t0 { &raw const pcsc_sys::g_rgSCardT0Pci } else { &raw const pcsc_sys::g_rgSCardT1Pci };
            pcsc_sys::SCardTransmit(self.card as _, how, apdu.as_ptr(), apdu.len() as _, null_mut(), reply.as_mut_ptr(), &mut len)
        } as D;
        if self.failed != 0 {
            return Err(Error::CardRemoved);
        }
        reply.truncate(len as usize);
        Ok(reply)
    }

    fn is_t0(&self) -> bool {
        self.t0
    }
}

fn on_card<R>(card: usize, work: impl FnOnce(&mut CardEdge) -> Rv<R>) -> Rv<R> {
    #[cfg(test)]
    if card == tests::HANDLE {
        let mut slot = tests::CARD.lock().unwrap_or_else(|e| e.into_inner());
        return work(&mut CardEdge::open(slot.as_mut().unwrap())?);
    }
    let mut link = Handle::new(card);
    if link.failed != 0 {
        return Err(Code(link.failed));
    }
    let r = CardEdge::open(&mut link).map_err(Code::from).and_then(|mut c| work(&mut c));
    // The service's own reason beats our general one.
    if link.failed != 0 { Err(Code(link.failed)) } else { r }
}

/// Turns the result into a code. A panic must never cross into Windows.
fn guard(f: impl FnOnce() -> Rv) -> D {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Err(UNEXPECTED)).err().map_or(0, |c| c.0)
}

// ---- the caller's memory ----

unsafe fn bytes<'a>(p: *const u8, len: D) -> Rv<&'a [u8]> {
    if p.is_null() || len as usize > isize::MAX as usize {
        return Err(BAD_PARAMETER);
    }
    Ok(std::slice::from_raw_parts(p, len as usize))
}

unsafe fn put<T>(to: *mut T, value: T) {
    if !to.is_null() {
        to.write_unaligned(value)
    }
}

/// Text from the caller, at most 255 characters. No text counts as empty.
unsafe fn wide(p: Wide) -> Rv<String> {
    let mut w = vec![];
    while !p.is_null() && *p.add(w.len()) != 0 {
        if w.len() == 255 {
            return Err(BAD_PARAMETER);
        }
        w.push(*p.add(w.len()));
    }
    Ok(String::from_utf16_lossy(&w))
}

fn word(d: &[u8], at: usize) -> Rv<D> {
    let b = d.get(at..at + 4).ok_or(BAD_PARAMETER)?;
    Ok(D::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn words(w: &[D]) -> Vec<u8> {
    w.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn version_in(v: D, allowed: &[D]) -> Rv {
    if allowed.contains(&v) { Ok(()) } else { Err(WRONG_VERSION) }
}

/// Exposes functions Windows calls: `card` is the open card, the rest as passed.
macro_rules! windows {
    ($($name:ident($card:ident $(, $arg:ident: $t:ty)*) $body:block)*) => {$(
        pub(crate) unsafe extern "system" fn $name(data: $crate::abi::C $(, $arg: $t)*) -> $crate::abi::D {
            $crate::guard(|| {
                let $card = $crate::Call::new(data)?;
                $body
            })
        }
    )*};
}
pub(crate) use windows;

// ---- opening and closing ----

const NO_CARD_MODE: D = 1;

/// The one function the library offers by name. Windows passes a structure with
/// the card's details and gets back the list of functions.
///
/// # Safety
/// `data` must point to a card structure as large as its version requires.
#[no_mangle]
pub unsafe extern "system" fn CardAcquireContext(data: *mut CardData, flags: D) -> D {
    guard(|| acquire(data, flags))
}

unsafe fn acquire(p: C, flags: D) -> Rv {
    if p.is_null() {
        return Err(BAD_PARAMETER);
    }
    let no_card = flags & NO_CARD_MODE != 0;
    let version = (*p).version;
    let memory = (*p).alloc.is_some() && (*p).realloc.is_some() && (*p).free.is_some();
    let details = !(*p).atr.is_null() && !(*p).card_name.is_null() && (7..=32).contains(&(*p).atr_len);
    if !memory || !(no_card || details) || flags != 0 && (version < 7 || flags != NO_CARD_MODE) {
        return Err(BAD_PARAMETER);
    }
    if !no_card {
        let atr = bytes((*p).atr, (*p).atr_len)?;
        if [0, 0xFF].iter().any(|b| atr.iter().all(|a| a == b)) {
            return Err(UNKNOWN_CARD);
        }
        if (*p).card == 0 {
            return Err(BAD_HANDLE);
        }
    }
    if version < 4 {
        return Err(WRONG_VERSION);
    }
    let version = version.min(7);
    (*p).version = version;
    if !no_card {
        // Fails here, not later, when the card is another kind.
        on_card((*p).card, |_| Ok(()))?;
    }
    fill(p, version, true);
    (*p).own = Box::into_raw(Box::new(Own { no_card, two_keys: None })).cast();
    Ok(())
}

/// Writes our functions into the structure, or clears them.
unsafe fn fill(p: C, version: D, on: bool) {
    macro_rules! set {
        ($($field:ident = $f:expr;)*) => {$( (*p).$field = on.then_some($f); )*};
    }
    set! {
        delete_context = delete_context;
        query_capabilities = keys::query_capabilities;
        delete_container = keys::delete_container;
        create_container = keys::create_container;
        get_container_info = keys::get_container_info;
        authenticate_pin = pins::authenticate_pin;
        get_challenge = pins::get_challenge;
        authenticate_challenge = pins::authenticate_challenge;
        unblock_pin = pins::unblock_pin;
        change_authenticator = pins::change_authenticator;
        deauthenticate = pins::deauthenticate;
        create_directory = files::create_directory;
        delete_directory = files::delete_directory;
        create_file = files::create_file;
        read_file = files::read_file;
        write_file = files::write_file;
        delete_file = files::delete_file;
        enum_files = files::enum_files;
        get_file_info = files::get_file_info;
        query_free_space = files::query_free_space;
        query_key_sizes = keys::query_key_sizes;
        sign_data = keys::sign_data;
        rsa_decrypt = keys::rsa_decrypt;
        construct_agreement = keys::construct_agreement;
    }
    if version >= 5 {
        set! {
            derive_key = keys::derive_key;
            destroy_agreement = keys::destroy_agreement;
        }
    }
    if version >= 6 {
        set! {
            get_challenge_ex = pins::get_challenge_ex;
            authenticate_ex = pins::authenticate_ex;
            change_authenticator_ex = pins::change_authenticator_ex;
            deauthenticate_ex = pins::deauthenticate_ex;
            get_container_property = props::get_container_property;
            set_container_property = props::set_container_property;
            get_property = props::get_property;
            set_property = props::set_property;
        }
    }
    if version >= 7 {
        set! {
            import_session_key_md = props::import_session_key_md;
            encrypt_data_md = props::encrypt_data_md;
            import_session_key = props::import_session_key;
            get_shared_key_handle = props::get_shared_key_handle;
            get_algorithm_property = props::get_algorithm_property;
            get_key_property = props::get_key_property;
            set_key_property = props::set_key_property;
            destroy_key = props::destroy_key;
            process_encrypted_data = props::process_encrypted_data;
            create_container_ex = keys::create_container_ex;
        }
    }
}

unsafe extern "system" fn delete_context(p: C) -> D {
    guard(|| {
        if p.is_null() {
            return Err(BAD_PARAMETER);
        }
        fill(p, (*p).version, false);
        let own = std::mem::replace(&mut (*p).own, null_mut::<c_void>());
        if !own.is_null() {
            drop(Box::from_raw(own.cast::<Own>()));
        }
        Ok(())
    })
}

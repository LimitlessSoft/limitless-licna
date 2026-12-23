//! Settings Windows reads and changes by name, and the version 7 functions the
//! original offers but always refuses.

use crate::abi::*;
use crate::pins::{pin_number, setup_of};
use crate::*;

const PIN_INFO: usize = 36;

/// Hands an answer to the caller's buffer. The length asked for comes back even
/// when nothing fits.
unsafe fn answer(d: &[u8], out: Bytes, room: D, out_len: *mut D) -> Rv {
    if (room as usize) < d.len() {
        return Err(SMALL_BUFFER);
    }
    std::ptr::copy_nonoverlapping(d.as_ptr(), out, d.len());
    put(out_len, d.len() as D);
    Ok(())
}

/// One PIN's setup, in Windows' own form.
fn pin_info(s: &[u8]) -> Vec<u8> {
    let at = |i: usize| s[i] as D;
    let mut d = words(&[6, at(0), at(1), at(2), at(3), 6, at(4)]);
    d.extend(&s[5..13]);
    d
}

windows! {
    get_property(call, name: Wide, out: Bytes, room: D, out_len: *mut D, flags: D) {
        let name = wide(name)?;
        if name.is_empty() || out.is_null() || out_len.is_null() {
            return Err(BAD_PARAMETER);
        }
        let give = |d: &[u8]| answer(d, out, room, out_len);
        // These three fill in a structure the caller started.
        let whole = |size: usize| {
            if (room as usize) < size {
                return Err(SMALL_BUFFER);
            }
            put(out_len, size as D);
            Ok(())
        };
        let done = |r: D| if r == 0 { Ok(()) } else { Err(Code(r)) };
        match (name.as_str(), flags) {
            ("Free Space", 0) => {
                whole(size_of::<FreeSpace>())?;
                done(files::query_free_space(call.data, 0, out.cast()))
            }
            ("Capabilities", 0) => {
                whole(size_of::<Capabilities>())?;
                done(keys::query_capabilities(call.data, out.cast()))
            }
            ("Key Sizes", kind) => {
                whole(size_of::<KeySizes>())?;
                done(keys::query_key_sizes(call.data, kind, 0, out.cast()))
            }
            ("Read Only Mode", 0) => give(&words(&[0])),
            ("Cache Mode", 0) => give(&words(&[call.card(|c| Ok(c.pin_setup()?[0]))? as D])),
            ("Supports Windows x.509 Enrollment", 0) => give(&words(&[call.card(|c| Ok(c.pin_setup()?[1]))? as D])),
            ("Card Identifier", 0) => give(&call.card(|c| Ok(c.read_named("", "cardid")?))?),
            ("PIN Information", pin @ 1..=7) => {
                give(&call.card(|c| Ok(pin_info(setup_of(&c.pin_setup()?, pin as u8)?)))?)
            }
            ("PIN List", 0) => give(&words(&[call.card(|c| Ok(c.abilities()?.pins))? as D * 2])),
            ("Authenticated State", 0) => give(&words(&[call.card(|c| Ok(c.abilities()?.logged_in))? as D * 2])),
            ("PIN Strength Verify", pin @ 1..=7) => {
                give(&words(&[call.card(|c| Ok(c.pin_setup()?[1 + pin as usize]))? as D]))
            }
            // Nothing on offer: a number of zero, and lists with no names.
            ("Key Import Support", 0) if call.version() == 7 => give(&[0; 4]),
            ("Algorithms", 1 | 2) | ("Padding Schemes" | "Chaining Modes", 0) if call.version() == 7 => give(&[0; 4]),
            ("Card Serial Number" | "PIN Strength Change" | "PIN Strength Unblock", _) => Err(UNSUPPORTED),
            _ => Err(BAD_PARAMETER),
        }
    }

    set_property(call, name: Wide, data: Bytes, len: D, flags: D) {
        let name = wide(name)?;
        let name = name.as_str();
        if name.is_empty() {
            return Err(BAD_PARAMETER);
        }
        const FOR_ADMIN: [&str; 8] = [
            "Cache Mode", "Supports Windows x.509 Enrollment", "Card Identifier", "PIN Information",
            "PIN Strength Verify", "Card Serial Number", "PIN Strength Change", "PIN Strength Unblock",
        ];
        if FOR_ADMIN.contains(&name) && call.card(|c| Ok(c.abilities()?.logged_in))? & 2 == 0 {
            return Err(NOT_LOGGED_IN);
        }
        // One number from the caller, no larger than `most`.
        let number = |least: D, most: D| -> Rv<u8> {
            let n = if len == 4 { word(bytes(data, 4)?, 0)? } else { return Err(BAD_PARAMETER) };
            if (least..=most).contains(&n) { Ok(n as u8) } else { Err(BAD_PARAMETER) }
        };
        let change = |at: usize, new: &[u8]| call.card(|c| {
            let mut s = c.pin_setup()?;
            s.get_mut(at..at + new.len()).ok_or(UNEXPECTED)?.copy_from_slice(new);
            Ok(c.save_pin_setup(&s)?)
        });
        match (name, flags) {
            ("Cache Mode", 0) => change(0, &[number(1, 3)?]),
            ("Supports Windows x.509 Enrollment", 0) => change(1, &[number(0, 1)?]),
            ("Card Identifier", 0) => {
                if len != 16 {
                    return Err(BAD_PARAMETER);
                }
                let id = bytes(data, len)?;
                call.card(|c| Ok(c.write_named("", "cardid", id)?))
            }
            ("PIN Information", pin @ 1..=7) => {
                if len as usize != PIN_INFO {
                    return Err(BAD_PARAMETER);
                }
                let d = bytes(data, len)?;
                if word(d, 0)? != 6 || word(d, 20)? != 6 {
                    return Err(WRONG_VERSION);
                }
                let mut s: Vec<u8> = [4, 8, 12, 16, 24].iter().map(|at| d[*at]).collect();
                s.extend(&d[28..36]);
                change(9 + 13 * (pin as usize - 1), &s)
            }
            ("PIN Strength Verify", pin @ 1..=7) => change(1 + pin as usize, &[number(0, 0xFF)?]),
            // For the original's PIN window. This driver has none, so nothing to keep.
            ("Parent Window", 0) if !data.is_null() && len as usize == size_of::<usize>() => Ok(()),
            ("PIN Context String", _) => Ok(()),
            (
                "Free Space" | "Capabilities" | "Key Sizes" | "Read Only Mode" | "PIN List" | "Authenticated State"
                | "Card Serial Number" | "PIN Strength Change" | "PIN Strength Unblock",
                _,
            ) => Err(UNSUPPORTED),
            ("Key Import Support" | "Algorithms" | "Padding Schemes" | "Chaining Modes", _) if call.version() == 7 => {
                Err(UNSUPPORTED)
            }
            _ => Err(BAD_PARAMETER),
        }
    }

    get_container_property(call, index: u8, name: Wide, out: Bytes, room: D, out_len: *mut D, flags: D) {
        if out.is_null() || out_len.is_null() || flags != 0 {
            return Err(BAD_PARAMETER);
        }
        match wide(name)?.as_str() {
            "Container Info" => {
                let size = size_of::<ContainerInfo>();
                if (room as usize) < size {
                    return Err(SMALL_BUFFER);
                }
                put(out_len, size as D);
                match keys::get_container_info(call.data, index, 0, out.cast()) {
                    0 => Ok(()),
                    r => Err(Code(r)),
                }
            }
            "PIN Identifier" => {
                let pin = call.card(|c| {
                    let container = call.container(c, index)?;
                    Ok(c.key_pin(container)?)
                })?;
                answer(&words(&[pin]), out, room, out_len)
            }
            _ => Err(BAD_PARAMETER),
        }
    }

    set_container_property(call, index: u8, name: Wide, data: Bytes, len: D, flags: D) {
        if data.is_null() || flags != 0 || wide(name)? != "PIN Identifier" || len != 4 {
            return Err(BAD_PARAMETER);
        }
        let pin = pin_number(word(bytes(data, 4)?, 0)?)?;
        if pin == 2 {
            return Err(BAD_PARAMETER);
        }
        call.card(|c| {
            let container = call.container(c, index)?;
            Ok(c.set_key_pin(container, pin)?)
        })
    }

    get_algorithm_property(_call, _algorithm: Wide, _property: Wide, _out: Bytes, _room: D, _len: *mut D, _flags: D) {
        Err(BAD_PARAMETER)
    }
}

/// Session keys on the card: the original answers "not supported" to them all.
macro_rules! refused {
    ($($name:ident($($t:ty),*);)*) => {$(
        pub(crate) unsafe extern "system" fn $name(_: C $(, _: $t)*) -> D {
            UNSUPPORTED.0
        }
    )*};
}

refused! {
    import_session_key_md(Wide, Wide, *mut usize, Bytes, D);
    encrypt_data_md(usize, Wide, Bytes, D, D, *mut *mut c_void, *mut D);
    import_session_key(u8, *mut c_void, Wide, Wide, *mut usize, Bytes, D, D);
    get_shared_key_handle(Bytes, D, *mut Bytes, *mut D, *mut usize);
    get_key_property(usize, Wide, Bytes, D, *mut D, D);
    set_key_property(usize, Wide, Bytes, D, D);
    destroy_key(usize);
    process_encrypted_data(usize, Wide, *mut c_void, D, Bytes, D, *mut D, D);
}

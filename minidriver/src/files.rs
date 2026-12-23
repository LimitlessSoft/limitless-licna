//! Files and folders on the card, as Windows sees them.
//!
//! One quirk comes from the original. Windows expects one key per container, but
//! some cards keep two in their only container. Those are shown to Windows as two
//! containers: the first with the key for signing in, the second with the key for
//! documents.

use crate::abi::*;
use crate::*;
use bridge_core::card::{CMAP_FLAGS, CMAP_KX_BITS, CMAP_RECORD, CMAP_SIG_BITS};
use bridge_core::store::Settings;
use bridge_core::token::{Access, EVERYONE, KEY_FOLDER};
use bridge_core::CardEdge;

const MAP: &str = "cmapfile";
const FRESHNESS: &str = "cardcf";

/// Who may read, write and use a file, in the order of Windows' own numbers.
const ACCESS: [Access; 6] =
    [[EVERYONE, 3, 0], [0, 3, 1], [EVERYONE, 2, 0], [0, 0, 0], [3, 3, 0], [2, 2, 0]];
const OTHER_ACCESS: D = 4;

/// A file or folder name. The card keeps names in small letters.
unsafe fn name(p: Text) -> Rv<String> {
    let mut b = vec![];
    while !p.is_null() && *p.add(b.len()) != 0 {
        if b.len() == 255 {
            return Err(BAD_PARAMETER);
        }
        b.push(*p.add(b.len()));
    }
    let s = String::from_utf8(b).map_err(|_| BAD_PARAMETER)?;
    Ok(s.to_ascii_lowercase())
}

/// The name of an existing file, which can't be missing.
unsafe fn file_name(p: Text) -> Rv<String> {
    let n = name(p)?;
    if n.is_empty() { Err(BAD_PARAMETER) } else { Ok(n) }
}

fn may_create(n: &str) -> Rv {
    let good = (1..=8).contains(&n.len()) && n.bytes().all(|b| (0x20..0x7F).contains(&b) && !b"\"*/:<>?\\|".contains(&b));
    if good { Ok(()) } else { Err(BAD_PARAMETER) }
}

/// Deleting from a card is off until the person allows it, as in the original.
pub(crate) fn may_delete() -> Rv {
    if Settings::load().allow_deleting { Ok(()) } else { Err(NOT_ALLOWED) }
}

fn holds_two_keys(map: &[u8]) -> bool {
    let bits = |at: usize| map[at] != 0 || map[at + 1] != 0;
    map.len() == CMAP_RECORD && bits(CMAP_SIG_BITS) && bits(CMAP_KX_BITS)
}

/// One container with two keys, written as two containers with one each.
fn split(map: &[u8]) -> Vec<u8> {
    let mut both = [map, map].concat();
    for (rec, (ending, flags, unused)) in
        both.chunks_exact_mut(CMAP_RECORD).zip([("_auth", 1, CMAP_SIG_BITS), ("_sign", 3, CMAP_KX_BITS)])
    {
        let len = rec[..CMAP_FLAGS].chunks_exact(2).take(34).take_while(|c| *c != [0, 0]).count();
        rec[len * 2..CMAP_FLAGS].fill(0);
        for (i, c) in ending.encode_utf16().enumerate() {
            rec[(len + i) * 2..][..2].copy_from_slice(&c.to_le_bytes());
        }
        rec[CMAP_FLAGS] = flags;
        rec[unused..unused + 2].fill(0);
    }
    both
}

impl Call {
    pub(crate) fn is_two_keys(&self, c: &mut CardEdge) -> Rv<bool> {
        if let Some(known) = self.two_keys() {
            return Ok(known);
        }
        let two = match c.read_named(KEY_FOLDER, MAP) {
            Ok(map) => holds_two_keys(&map),
            Err(Error::Refused(_)) => false,
            Err(e) => return Err(e.into()),
        };
        self.remember_two_keys(Some(two));
        Ok(two)
    }

    /// The card's own container for one Windows knows by number.
    pub(crate) fn container(&self, c: &mut CardEdge, index: u8) -> Rv<u8> {
        Ok(if index != 0 && self.is_two_keys(c)? { index - 1 } else { index })
    }

    fn real_name(&self, c: &mut CardEdge, dir: &str, file: String) -> Rv<String> {
        Ok(if dir == KEY_FOLDER && file == "ksc01" && self.is_two_keys(c)? { "ksc00".into() } else { file })
    }
}

windows! {
    create_directory(call, dir: Text, access: D) {
        let dir = name(dir)?;
        may_create(&dir)?;
        let who = match access {
            1 => 3,
            2 => 2,
            _ => return Err(BAD_PARAMETER),
        };
        call.card(|c| Ok(c.add_folder(&dir, who)?))
    }

    delete_directory(call, dir: Text) {
        let dir = file_name(dir)?;
        call.card(|c| {
            c.list(&dir)?;
            may_delete()?;
            Ok(c.remove_folder(&dir)?)
        })
    }

    create_file(call, dir: Text, file: Text, size: D, access: D) {
        let (dir, file) = (name(dir)?, name(file)?);
        may_create(&file)?;
        let access = *access.checked_sub(1).and_then(|i| ACCESS.get(i as usize)).ok_or(BAD_PARAMETER)?;
        call.card(|c| {
            if size > (c.abilities()?.free as D).saturating_sub(2) {
                return Err(BAD_PARAMETER);
            }
            Ok(c.add_file(&dir, &file, size as usize, access)?)
        })
    }

    read_file(call, dir: Text, file: Text, flags: D, out: *mut Bytes, out_len: *mut D) {
        let from_root = dir.is_null();
        let (dir, file) = (name(dir)?, file_name(file)?);
        if flags != 0 || out.is_null() || out_len.is_null() {
            return Err(BAD_PARAMETER);
        }
        let d = call.card(|c| {
            let real = call.real_name(c, &dir, file.clone())?;
            let mut d = c.read_named(&dir, &real)?;
            if dir == KEY_FOLDER && file == MAP {
                let two = holds_two_keys(&d);
                call.remember_two_keys(Some(two));
                if two {
                    d = split(&d);
                }
            }
            if from_root && file == FRESHNESS && d.len() > 5 && call.is_two_keys(c)? {
                // Other counts than the card's own, or Windows would go on using
                // what it remembered from before the split.
                for at in [2, 4] {
                    let n = u16::from_le_bytes([d[at], d[at + 1]]).wrapping_add(0x111);
                    d[at..at + 2].copy_from_slice(&n.to_le_bytes());
                }
            }
            Ok(d)
        })?;
        put(out_len, d.len() as D);
        put(out, call.give(&d)?);
        Ok(())
    }

    write_file(call, dir: Text, file: Text, flags: D, data: Bytes, len: D) {
        let (dir, file) = (name(dir)?, file_name(file)?);
        if flags != 0 {
            return Err(BAD_PARAMETER);
        }
        let d = bytes(data, len)?;
        call.card(|c| {
            let now = c.file_info(&dir, &file)?.size;
            if d.len() > 0x7FF0 || d.len() > now + (c.abilities()?.free as usize).saturating_sub(2) {
                return Err(NO_ROOM);
            }
            c.write_named(&dir, &file, d)?;
            if dir == KEY_FOLDER {
                if file == MAP {
                    call.remember_two_keys(None);
                }
                // A certificate: other programs find it through the card's list.
                if d.starts_with(&[1, 0]) {
                    c.list_certificate(&file)?;
                }
            }
            Ok(())
        })
    }

    delete_file(call, dir: Text, file: Text, flags: D) {
        let (dir, file) = (name(dir)?, file_name(file)?);
        if flags != 0 {
            return Err(BAD_PARAMETER);
        }
        call.card(|c| {
            c.file_info(&dir, &file)?;
            may_delete()?;
            Ok(c.remove_file(&dir, &file)?)
        })
    }

    enum_files(call, dir: Text, out: *mut Bytes, out_len: *mut D, flags: D) {
        if out.is_null() || out_len.is_null() || flags != 0 {
            return Err(BAD_PARAMETER);
        }
        let dir = name(dir)?;
        let names = call.card(|c| {
            let mut names = c.list(&dir)?;
            if call.is_two_keys(c)? {
                names.iter_mut().filter(|n| *n == "ksc00").for_each(|n| *n = "ksc01".into());
            }
            Ok(names)
        })?;
        if names.is_empty() {
            return Err(NO_FILE);
        }
        // Each name ends with a zero, and one more ends the list.
        let d = [names.join("\0").into_bytes(), vec![0, 0]].concat();
        put(out_len, d.len() as D);
        put(out, call.give(&d)?);
        Ok(())
    }

    get_file_info(call, dir: Text, file: Text, info: *mut FileInfo) {
        let (dir, file) = (name(dir)?, file_name(file)?);
        if info.is_null() {
            return Err(BAD_PARAMETER);
        }
        version_in((*info).version, &[0, 1])?;
        let i = call.card(|c| {
            let real = call.real_name(c, &dir, file)?;
            Ok(c.file_info(&dir, &real)?)
        })?;
        (*info).size = i.size as D;
        (*info).access = ACCESS.iter().position(|a| *a == i.access).map_or(OTHER_ACCESS, |n| n as D + 1);
        Ok(())
    }

    query_free_space(call, flags: D, out: *mut FreeSpace) {
        if flags != 0 || out.is_null() {
            return Err(BAD_PARAMETER);
        }
        version_in((*out).version, &[0, 1])?;
        (*out).bytes = call.card(|c| Ok(c.abilities()?.free as D))?;
        // "Unknown": the card has no fixed number of containers.
        (*out).containers = D::MAX;
        (*out).most_containers = D::MAX;
        Ok(())
    }
}

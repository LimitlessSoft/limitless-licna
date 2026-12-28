//! What was done to a document after it was signed. A PDF is changed by adding
//! to its end, so the signed version is still in the file and can be compared.

use lopdf::{Dictionary, Document as File, Object, ObjectId};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Later {
    Nothing,
    /// Others signed it, or proofs for signatures were added.
    Signatures,
    /// Forms were filled in.
    Filled,
    /// Notes, stamps, attachments or the like. The pages under them are the same.
    Added,
    /// The pages themselves are different.
    Changed,
}

const NONE: Object = Object::Null;

fn follow<'a>(file: &'a File, o: &'a Object) -> &'a Object {
    file.dereference(o).map_or(&NONE, |(_, o)| o)
}

fn get<'a>(file: &'a File, d: &'a Dictionary, key: &[u8]) -> &'a Object {
    d.get(key).map_or(&NONE, |o| follow(file, o))
}

/// Whether two things are the same with everything they refer to. Other pages
/// and owners aren't followed, as they are compared on their own.
fn same(old: (&File, &Object), new: (&File, &Object)) -> bool {
    let (a, b) = (old.0, new.0);
    let mut todo = vec![(old.1, new.1)];
    let mut seen: HashSet<(ObjectId, ObjectId)> = HashSet::new();
    while let Some((x, y)) = todo.pop() {
        if let (Object::Reference(i), Object::Reference(j)) = (x, y) {
            if !seen.insert((*i, *j)) {
                continue;
            }
            let page = |f: &File, id| f.get_dictionary(id).is_ok_and(|d| d.has_type(b"Page"));
            if i == j && page(a, *i) && page(b, *j) {
                continue;
            }
        }
        // The keys both have, if neither has others.
        let shared = |x: &Dictionary, y: &Dictionary| -> Option<HashSet<Vec<u8>>> {
            let keys = |d: &Dictionary| {
                // Some signatures refer to the whole document.
                let whole = d.has(b"TransformMethod");
                let all = d.iter().filter(|(k, v)| !matches!(k.as_slice(), b"Parent" | b"P") && !(whole && k.as_slice() == b"Data") && !matches!(v, Object::Null));
                all.map(|(k, _)| k.clone()).collect::<HashSet<_>>()
            };
            let (p, q) = (keys(x), keys(y));
            (p == q).then_some(p)
        };
        match (follow(a, x), follow(b, y)) {
            (Object::Array(x), Object::Array(y)) => {
                if x.len() != y.len() {
                    return false;
                }
                todo.extend(x.iter().zip(y));
            }
            (Object::Dictionary(x), Object::Dictionary(y)) => {
                let Some(keys) = shared(x, y) else { return false };
                todo.extend(keys.iter().filter_map(|k| Some((x.get(k).ok()?, y.get(k).ok()?))));
            }
            (Object::Stream(x), Object::Stream(y)) => {
                let Some(keys) = shared(&x.dict, &y.dict) else { return false };
                if x.content != y.content {
                    return false;
                }
                todo.extend(keys.iter().filter_map(|k| Some((x.dict.get(k).ok()?, y.dict.get(k).ok()?))));
            }
            // Written in another way, but the same text.
            (Object::String(x, _), Object::String(y, _)) => {
                if x != y {
                    return false;
                }
            }
            // 612 and 612.0 are the same place on a page.
            (x, y) => {
                let number = |o: &Object| o.as_float().ok();
                if x != y && (number(x).is_none() || number(x) != number(y)) {
                    return false;
                }
            }
        }
    }
    true
}

/// What a dictionary has at `key`, or else its owners.
fn inherited<'a>(file: &'a File, d: &'a Dictionary, key: &[u8]) -> &'a Object {
    let mut d = d;
    for _ in 0..64 {
        match get(file, d, key) {
            Object::Null => {}
            o => return o,
        }
        match get(file, d, b"Parent") {
            Object::Dictionary(up) => d = up,
            _ => break,
        }
    }
    &NONE
}

fn is_signature(file: &File, field: &Dictionary) -> bool {
    matches!(inherited(file, field, b"FT"), Object::Name(n) if n == b"Sig")
}

/// Every field of the document's form, with what it holds itself.
pub fn fields(file: &File) -> BTreeMap<ObjectId, &Dictionary> {
    let mut all = BTreeMap::new();
    let form = file.catalog().map(|c| get(file, c, b"AcroForm"));
    let Ok(Object::Dictionary(form)) = form else { return all };
    let mut todo: Vec<&Object> = get(file, form, b"Fields").as_array().into_iter().flatten().collect();
    while let Some(o) = todo.pop() {
        let (Object::Reference(id), Object::Dictionary(d)) = (o, follow(file, o)) else { continue };
        if all.insert(*id, d).is_none() {
            todo.extend(get(file, d, b"Kids").as_array().into_iter().flatten());
        }
    }
    all
}

/// The signatures in a document: what the fields for them hold.
pub fn signatures(file: &File) -> Vec<&Dictionary> {
    let mut seen = HashSet::new();
    let all = fields(file).into_values().filter(|d| is_signature(file, d)).filter_map(|d| {
        let v = d.get(b"V").ok()?;
        if let Object::Reference(id) = v {
            if !seen.insert(*id) {
                return None;
            }
        }
        follow(file, v).as_dict().ok()
    });
    all.collect()
}

/// Whether this signature was there, just as it is now, in an older version.
/// If not, it is a copy of another one, or somebody changed what it says.
pub fn was_in(old: &File, signature: &Dictionary, new: &File) -> bool {
    let now = Object::Dictionary(signature.clone());
    signatures(old).into_iter().any(|was| same((old, &Object::Dictionary(was.clone())), (new, &now)))
}

/// The keys that tell nothing about how a page looks.
const PAGE_ASIDE: [&[u8]; 7] =
    [b"Annots", b"Parent", b"Tabs", b"LastModified", b"Metadata", b"PieceInfo", b"StructParents"];
const CATALOG_ASIDE: [&[u8]; 9] =
    [b"AcroForm", b"DSS", b"Extensions", b"Perms", b"Metadata", b"Version", b"Pages", b"Type", b"StructTreeRoot"];
const FROM_OWNERS: [&[u8]; 4] = [b"Resources", b"MediaBox", b"CropBox", b"Rotate"];

fn keys<'a>(a: &'a Dictionary, b: &'a Dictionary, aside: &'a [&[u8]]) -> impl Iterator<Item = &'a [u8]> {
    a.iter().chain(b.iter()).map(|(k, _)| k.as_slice()).filter(|k| !aside.contains(k))
}

pub fn compare(old: &File, new: &File) -> Later {
    let mut most = Later::Signatures;
    let pages: Vec<ObjectId> = old.page_iter().collect();
    if pages.is_empty() || pages != new.page_iter().collect::<Vec<_>>() {
        return Later::Changed;
    }
    for id in pages {
        let (Ok(a), Ok(b)) = (old.get_dictionary(id), new.get_dictionary(id)) else { return Later::Changed };
        let own = keys(a, b, &PAGE_ASIDE).all(|k| {
            let (x, y) = (a.get(k).unwrap_or(&NONE), b.get(k).unwrap_or(&NONE));
            FROM_OWNERS.contains(&k) || same((old, x), (new, y))
        });
        if !own || !FROM_OWNERS.iter().all(|k| same((old, inherited(old, a, k)), (new, inherited(new, b, k)))) {
            return Later::Changed;
        }
        most = most.max(notes(old, a, new, b));
    }
    let (Ok(a), Ok(b)) = (old.catalog(), new.catalog()) else { return Later::Changed };
    for k in keys(a, b, &CATALOG_ASIDE) {
        if !same((old, a.get(k).unwrap_or(&NONE)), (new, b.get(k).unwrap_or(&NONE))) {
            // Which layers are seen.
            most = most.max(if k == b"OCProperties" { Later::Changed } else { Later::Added });
        }
    }
    let before = fields(old);
    for (id, d) in fields(new) {
        if is_signature(new, d) {
            continue;
        }
        let was = before.get(&id).and_then(|d| d.get(b"V").ok()).unwrap_or(&NONE);
        if !same((old, was), (new, d.get(b"V").unwrap_or(&NONE))) {
            most = most.max(Later::Filled);
        }
    }
    most
}

/// What is different among the things that lie on a page: notes, stamps, fields.
fn notes(old: &File, a: &Dictionary, new: &File, b: &Dictionary) -> Later {
    let list = |f, d| get(f, d, b"Annots").as_array().map_or(&[][..], |l| l.as_slice());
    let (before, now) = (list(old, a), list(new, b));
    let mut most = Later::Nothing;
    let same_one = |x: &Object, y: &Object| match (x, y) {
        (Object::Reference(i), Object::Reference(j)) => i == j,
        _ => same((old, x), (new, y)),
    };
    if before.iter().any(|x| !now.iter().any(|y| same_one(x, y))) {
        return Later::Added;
    }
    for y in now {
        let was = before.iter().find(|x| same_one(x, y));
        if was.is_some_and(|x| same((old, x), (new, y))) {
            continue;
        }
        let Object::Dictionary(d) = follow(new, y) else { continue };
        let field = matches!(get(new, d, b"Subtype"), Object::Name(n) if n == b"Widget");
        let empty_before = was.is_none_or(|x| {
            follow(old, x).as_dict().is_ok_and(|d| matches!(inherited(old, d, b"V"), Object::Null))
        });
        most = most.max(match (field, is_signature(new, d)) {
            // A new signature, or one in a field that was waiting for it.
            (true, true) if empty_before => Later::Signatures,
            (true, false) => Later::Filled,
            _ => Later::Added,
        });
    }
    most
}

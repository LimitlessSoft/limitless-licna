//! Adds to a PDF without touching what is there: everything new goes after the
//! end of the old file, so signatures already in it stay good.

use crate::look::Pixels;
use crate::view::Page;
use crate::{cms, Document, Look, Problem};
use bridge_core::crypto::Hash;
use bridge_core::CertInfo;
use chrono::{DateTime, Local};
use lopdf::{
    dictionary, text_string, Dictionary, Document as File, IncrementalDocument, Object, ObjectId, Stream, StringFormat,
};

/// Room for the signature, in bytes: it is made after the file is laid out.
const ROOM: usize = 16 * 1024;
/// Stands where the signed parts of the file are listed, until they are known.
const RANGE: [i64; 4] = [0, 9_999_999_991, 9_999_999_992, 9_999_999_993];

/// Shown when printed, and not to be moved.
const FIXED: i64 = 4 + 128;
const READ_ONLY: i64 = 64;

/// Something on a page. The place is as seen, in points from the top left.
#[derive(Clone)]
pub struct Stamp {
    /// Counted from 0.
    pub page: usize,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub look: Look,
    /// The same in words, for programs that read documents aloud.
    pub words: String,
}

fn broken(_: lopdf::Error) -> Problem {
    Problem::NotPdf
}

fn read(bytes: &[u8]) -> Result<File, Problem> {
    let file = File::load_mem(bytes).map_err(|e| match e {
        lopdf::Error::InvalidPassword | lopdf::Error::Decryption(_) => Problem::Encrypted,
        _ => Problem::NotPdf,
    })?;
    if file.was_encrypted() || file.trailer.has(b"Encrypt") {
        return Err(Problem::Encrypted);
    }
    // A file whose list of parts is lost can be read, but not added to.
    if file.xref_start == 0 {
        return Err(Problem::NotPdf);
    }
    Ok(file)
}

/// Whether the file can be signed at all; returns how many pages it has.
pub(crate) fn check(bytes: &[u8]) -> Result<usize, Problem> {
    let file = read(bytes)?;
    if changes_allowed(&file) == Some(1) {
        return Err(Problem::Locked);
    }
    Ok(file.page_iter().count())
}

/// What the author's certification allows (ISO 32000-1, 12.8.2.2): 1 nothing,
/// 2 forms and signatures, 3 also notes. None without one.
pub(crate) fn changes_allowed(file: &File) -> Option<i64> {
    let inside = |d: &Dictionary, key: &[u8]| -> Option<Dictionary> {
        file.dereference(d.get(key).ok()?).ok()?.1.as_dict().ok().cloned()
    };
    let signature = inside(&inside(file.catalog().ok()?, b"Perms")?, b"DocMDP")?;
    let list = file.dereference(signature.get(b"Reference").ok()?).ok()?.1.as_array().ok()?.clone();
    let level = list.iter().find_map(|r| {
        let r = file.dereference(r).ok()?.1.as_dict().ok()?.clone();
        inside(&r, b"TransformParams")?.get(b"P").ok()?.as_i64().ok()
    });
    Some(level.unwrap_or(2))
}

/// Puts the look into a file as something that can be drawn; `turn` rotates it.
fn add_look(file: &mut File, look: &Look, turn: [f64; 4]) -> Result<ObjectId, Problem> {
    let mut inside = Dictionary::new();
    if let Some(p) = &look.picture {
        let id = add_pixels(file, p)?;
        inside.set("XObject", dictionary! { "Im" => id });
    }
    let matrix: Vec<Object> = turn.iter().chain(&[0.0, 0.0]).map(|n| Object::Real(*n)).collect();
    let form = dictionary! {
        "Type" => "XObject",
        "Subtype" => "Form",
        "BBox" => vec![0.into(), 0.into(), look.width.into(), look.height.into()],
        "Matrix" => matrix,
        "Resources" => inside,
    };
    let mut form = Stream::new(form, look.draw.clone());
    form.compress().map_err(broken)?;
    Ok(file.add_object(form))
}

fn add_pixels(file: &mut File, p: &Pixels) -> Result<ObjectId, Problem> {
    let mut add = |colors: &str, data: &[u8], mask: Option<ObjectId>| {
        let mut d = dictionary! {
            "Type" => "XObject",
            "Subtype" => "Image",
            "Width" => p.width as i64,
            "Height" => p.height as i64,
            "ColorSpace" => colors,
            "BitsPerComponent" => 8,
        };
        if let Some(m) = mask {
            d.set("SMask", m);
        }
        let mut s = Stream::new(d, data.to_vec());
        s.compress().map_err(broken)?;
        Ok(file.add_object(s))
    };
    let clear = p.alpha.iter().any(|a| *a != 255);
    let mask = if clear { Some(add("DeviceGray", &p.alpha, None)?) } else { None };
    add("DeviceRGB", &p.rgb, mask)
}

/// A file with nothing but this in it.
pub(crate) fn alone(look: &Look) -> Result<Vec<u8>, Problem> {
    let mut file = File::with_version("1.5");
    let form = add_look(&mut file, look, [1.0, 0.0, 0.0, 1.0])?;
    let pages = file.new_object_id();
    let draw = file.add_object(Stream::new(Dictionary::new(), b"/Look Do".to_vec()));
    let page = file.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages,
        "MediaBox" => vec![0.into(), 0.into(), look.width.into(), look.height.into()],
        "Resources" => dictionary! { "XObject" => dictionary! { "Look" => form } },
        "Contents" => draw,
    });
    let list = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
    file.objects.insert(pages, list.into());
    let catalog = file.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    file.trailer.set("Root", catalog);
    let mut out = vec![];
    file.save_to(&mut out).map_err(|_| Problem::NotPdf)?;
    Ok(out)
}

/// Where a stamp is in the file's own directions, and how to turn it so that
/// it is upright on a page that is shown turned.
fn place(page: &Page, s: &Stamp) -> (Vec<Object>, [f64; 4]) {
    let [a, b, c, d, e, f] = page.to_file;
    let spot = |x: f32, y: f32| (a * x as f64 + c * y as f64 + e, b * x as f64 + d * y as f64 + f);
    let (p, q) = (spot(s.x, s.y), spot(s.x + s.width, s.y + s.height));
    let rect = [p.0.min(q.0), p.1.min(q.1), p.0.max(q.0), p.1.max(q.1)];
    (rect.iter().map(|n| Object::Real(*n)).collect(), [a, b, -c, -d])
}

/// The list at `key` of a dictionary, ready to add to. It may be a part of its
/// own, and may come from the old file.
fn add_to_list(file: &mut IncrementalDocument, owner: ObjectId, key: &str, new: Vec<Object>) -> Result<(), Problem> {
    file.opt_clone_object_to_new_document(owner).map_err(broken)?;
    let there = file.new_document.get_dictionary(owner).map_err(broken)?.get(key.as_bytes()).ok().cloned();
    if let Some(Object::Reference(id)) = there {
        file.opt_clone_object_to_new_document(id).map_err(broken)?;
        let list = file.new_document.get_object_mut(id).and_then(Object::as_array_mut).map_err(broken)?;
        list.extend(new);
        return Ok(());
    }
    let mut list = match there {
        Some(Object::Array(a)) => a,
        _ => vec![],
    };
    list.extend(new);
    file.new_document.get_dictionary_mut(owner).map_err(broken)?.set(key, list);
    Ok(())
}

/// The form of the document as a part of its own, made if there is none.
fn form(file: &mut IncrementalDocument) -> Result<ObjectId, Problem> {
    let root = file.get_prev_documents().trailer.get(b"Root").and_then(Object::as_reference).map_err(broken)?;
    file.opt_clone_object_to_new_document(root).map_err(broken)?;
    let there = file.new_document.get_dictionary(root).map_err(broken)?.get(b"AcroForm").ok().cloned();
    let id = match there {
        Some(Object::Reference(id)) => {
            file.opt_clone_object_to_new_document(id).map_err(broken)?;
            id
        }
        other => {
            let d = match other {
                Some(Object::Dictionary(d)) => d,
                _ => Dictionary::new(),
            };
            let id = file.new_document.add_object(d);
            file.new_document.get_dictionary_mut(root).map_err(broken)?.set("AcroForm", id);
            id
        }
    };
    // There are signatures, and changes may only be added at the end.
    file.new_document.get_dictionary_mut(id).map_err(broken)?.set("SigFlags", 3);
    Ok(id)
}

/// A name no other field in the document has.
fn field_name(file: &File) -> String {
    let taken = |name: &str| {
        let same = |o: &Object| {
            let t = o.as_dict().and_then(|d| d.get(b"T")).and_then(Object::as_str);
            t.is_ok_and(|t| t == name.as_bytes())
        };
        file.objects.values().any(same)
    };
    (1..).map(|n| format!("Potpis{n}")).find(|n| !taken(n)).unwrap_or_default()
}

/// As PDF writes it: D:20261228143000+01'00'
fn date(t: DateTime<Local>) -> String {
    format!("{}{}'", t.format("D:%Y%m%d%H%M%S"), t.format("%:z").to_string().replace(':', "'"))
}

/// Puts the stamps on the document and signs all of it. The first stamp shows
/// the signature itself: clicking it in a PDF program tells whether it's good.
/// `key` signs a SHA-256 digest with the certificate's key (PKCS#1 v1.5).
pub fn sign(
    document: &Document,
    stamps: &[Stamp],
    cert: &CertInfo,
    name: &str,
    now: DateTime<Local>,
    key: impl FnOnce(&[u8]) -> bridge_core::Result<Vec<u8>>,
) -> Result<Vec<u8>, Problem> {
    let old = read(&document.bytes)?;
    if stamps.len() > 1 && changes_allowed(&old) == Some(2) {
        return Err(Problem::OnlySignature);
    }
    let pages: Vec<ObjectId> = old.page_iter().collect();
    let field = field_name(&old);
    let mut file = IncrementalDocument::create_from(document.bytes.to_vec(), old);

    let signature = file.new_document.add_object(dictionary! {
        "Type" => "Sig",
        "Filter" => "Adobe.PPKLite",
        "SubFilter" => "ETSI.CAdES.detached",
        "ByteRange" => RANGE.map(Object::Integer).to_vec(),
        "Contents" => Object::String(vec![0; ROOM], StringFormat::Hexadecimal),
        "M" => Object::string_literal(date(now)),
        "Name" => text_string(name),
    });

    let mut shown = dictionary! {
        "Type" => "Annot",
        "Subtype" => "Widget",
        "FT" => "Sig",
        "T" => text_string(&field),
        "V" => signature,
        "F" => FIXED,
        "Rect" => vec![0.into(), 0.into(), 0.into(), 0.into()],
    };
    let first = stamps.first().map_or(0, |s| s.page);
    shown.set("P", *pages.get(first).ok_or(Problem::NotPdf)?);
    let mut fields = vec![];
    for (n, s) in stamps.iter().enumerate() {
        let (page, id) = document.pages.get(s.page).zip(pages.get(s.page)).ok_or(Problem::NotPdf)?;
        let (rect, turn) = place(page, s);
        let look = add_look(&mut file.new_document, &s.look, turn)?;
        let mut d = if n == 0 {
            shown.clone()
        } else {
            dictionary! {
                "Type" => "Annot",
                "Subtype" => "Stamp",
                "F" => FIXED + READ_ONLY,
                "P" => *id,
                "Contents" => text_string(&s.words),
            }
        };
        d.set("Rect", rect);
        d.set("AP", dictionary! { "N" => look });
        let d = file.new_document.add_object(d);
        add_to_list(&mut file, *id, "Annots", vec![d.into()])?;
        if n == 0 {
            fields.push(d.into());
        }
    }
    if stamps.is_empty() {
        let d = file.new_document.add_object(shown);
        add_to_list(&mut file, pages[first], "Annots", vec![d.into()])?;
        fields.push(d.into());
    }
    let form = form(&mut file)?;
    add_to_list(&mut file, form, "Fields", fields)?;

    let mut out = vec![];
    file.save_to(&mut out).map_err(|_| Problem::NotPdf)?;
    fill_in(&mut out, document.bytes.len(), cert, key)?;
    Ok(out)
}

fn find(all: &[u8], from: usize, what: &[u8]) -> Option<usize> {
    all.get(from..)?.windows(what.len()).position(|w| w == what).map(|n| from + n)
}

/// Says which parts of the file are signed, signs them, and puts the signature
/// in the room left for it.
fn fill_in(
    out: &mut [u8],
    new: usize,
    cert: &CertInfo,
    key: impl FnOnce(&[u8]) -> bridge_core::Result<Vec<u8>>,
) -> Result<(), Problem> {
    let room = [&b"<"[..], &vec![b'0'; ROOM * 2], b">"].concat();
    let start = find(out, new, &room).ok_or(Problem::NotPdf)?;
    let end = start + room.len();
    let numbers = [(1, start), (2, end), (3, out.len() - end)];
    for (n, value) in numbers {
        let mark = RANGE[n].to_string();
        let at = find(out, new, mark.as_bytes()).ok_or(Problem::NotPdf)?;
        out[at..at + mark.len()].copy_from_slice(format!("{value:<w$}", w = mark.len()).as_bytes());
    }
    let mut hash = Hash::Sha256.start();
    hash.update(&out[..start]);
    hash.update(&out[end..]);
    let signature = cms::sign(cert, &hash.finalize(), key)?;
    if signature.len() > ROOM {
        return Err(Problem::NotPdf);
    }
    let text = bridge_core::cert::hex(&signature, "");
    out[start + 1..start + 1 + text.len()].copy_from_slice(text.as_bytes());
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::look::{self, Hand, Ink};
    use bridge_core::card::{CardCert, KeySlot};
    use bridge_core::crypto::{self, Algorithm};
    use bridge_core::practice::{PracticeState, VirtualCard};
    use bridge_core::{CardEdge, SignInput};
    use std::sync::OnceLock;

    /// A pretend card, kept in memory only.
    pub fn card() -> &'static (PracticeState, CardCert) {
        static CARD: OnceLock<(PracticeState, CardCert)> = OnceLock::new();
        CARD.get_or_init(|| {
            let mut v = VirtualCard::new(PracticeState::create().unwrap());
            let certs = CardEdge::open(&mut v).unwrap().certificates().unwrap();
            let cert = certs.into_iter().find(|c| c.slot == KeySlot::Signature).unwrap();
            (v.state, cert)
        })
    }

    fn sign_it(d: &Document, stamps: &[Stamp]) -> Result<Vec<u8>, Problem> {
        sign_as(d, stamps, &CertInfo::read(&card().1).unwrap())
    }

    /// Signs with the card's key, but any certificate.
    pub fn sign_as(d: &Document, stamps: &[Stamp], as_cert: &CertInfo) -> Result<Vec<u8>, Problem> {
        let (state, cert) = card();
        sign(d, stamps, as_cert, "Ana Anić", Local::now(), |digest| {
            let mut v = VirtualCard::new(state.clone());
            let mut c = CardEdge::open(&mut v)?;
            c.verify_pin("1234")?;
            c.sign(cert.key_fid.unwrap(), SignInput::Pkcs1(&crypto::digest_info(Hash::Sha256, digest)))
        })
    }

    /// Two pages, the second one shown turned by `turn`.
    pub fn sample(turn: i64, old_kind: bool) -> Vec<u8> {
        let mut f = File::with_version("1.4");
        if old_kind {
            f.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;
        }
        let pages = f.new_object_id();
        let kids: Vec<Object> = [0, turn]
            .iter()
            .map(|t| {
                let draw = f.add_object(Stream::new(Dictionary::new(), b"0.9 g 100 100 50 50 re f".to_vec()));
                let page = dictionary! {
                    "Type" => "Page", "Parent" => pages, "Contents" => draw, "Rotate" => *t,
                    "MediaBox" => vec![10.into(), 20.into(), 410.into(), 620.into()],
                };
                f.add_object(page).into()
            })
            .collect();
        f.objects.insert(pages, dictionary! { "Type" => "Pages", "Kids" => kids, "Count" => 2 }.into());
        let root = f.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        f.trailer.set("Root", root);
        let mut out = vec![];
        f.save_to(&mut out).unwrap();
        out
    }

    pub fn stamp(page: usize, x: f32, y: f32, look: Look) -> Stamp {
        Stamp { page, x, y, width: look.width, height: look.height, look, words: "Čitko".into() }
    }

    /// Checks the last signature in a file the way other programs do.
    fn is_good(all: &[u8]) -> bool {
        let file = File::load_mem(all).unwrap();
        let signatures = file.objects.values().filter_map(|o| o.as_dict().ok());
        let last = signatures.filter(|d| d.has(b"ByteRange")).max_by_key(|d| range(d)[2]).unwrap();
        let r = range(last);
        assert_eq!((r[0], r[2] + r[3]), (0, all.len()), "all of the file is signed");
        let digest = Hash::Sha256.digest(&[&all[..r[1]], &all[r[2]..]].concat());
        let made = last.get(b"Contents").unwrap().as_str().unwrap();
        let has = find(made, 0, &digest).is_some();
        // The signed attributes are the only thing in it tagged this way after the certificate.
        let cert = &card().1.der;
        let after = find(made, 0, cert).unwrap() + cert.len();
        let start = find(made, after, &[0xA0, 0x81]).unwrap();
        let len = made[start + 2] as usize;
        let mut attributes = made[start..start + 3 + len].to_vec();
        attributes[0] = 0x31;
        let sig = find(made, start, &[0x04, 0x82, 1, 0]).unwrap() + 4;
        let signed = Hash::Sha256.digest(&attributes);
        has && crypto::verify(cert, Algorithm::Pkcs1(Hash::Sha256), &signed, &made[sig..sig + 256]).unwrap()
    }

    fn range(d: &Dictionary) -> Vec<usize> {
        let list = d.get(b"ByteRange").unwrap().as_array().unwrap();
        list.iter().map(|n| n.as_i64().unwrap() as usize).collect()
    }

    #[test]
    fn signs_again_and_again() {
        for old_kind in [true, false] {
            let bytes = sample(0, old_kind);
            let doc = Document::open(bytes.clone()).unwrap();
            let name = look::signature("Ana Anić", Hand::Formal, Ink::Blue, true, 0.0);
            let text = look::text("Potpisala Ana", Ink::Black);
            let one = sign_it(&doc, &[stamp(1, 50.0, 60.0, name), stamp(0, 20.0, 30.0, text)]).unwrap();
            assert!(one.starts_with(&bytes) && is_good(&one));

            // A second signature leaves the first as it was, and may show nothing.
            let two = sign_it(&Document::open(one.clone()).unwrap(), &[]).unwrap();
            assert!(two.starts_with(&one) && is_good(&two));
            let file = File::load_mem(&two).unwrap();
            let named = |n: &str| file.objects.values().filter(|o| {
                o.as_dict().and_then(|d| d.get(b"T")).and_then(Object::as_str).is_ok_and(|t| t == n.as_bytes())
            }).count();
            assert_eq!((named("Potpis1"), named("Potpis2")), (1, 1));

            let mut changed = two;
            changed[bytes.len() / 2] ^= 1;
            assert!(File::load_mem(&changed).is_err() || !is_good(&changed));
        }
    }

    /// What is put on a page is seen where it was put, also on turned pages.
    #[test]
    fn stays_in_place() {
        for turn in [0, 90, 180, 270] {
            let doc = Document::open(sample(turn, true)).unwrap();
            let page = &doc.pages[1];
            assert_eq!(page.width, if turn % 180 == 0 { 400.0 } else { 600.0 });
            // Red at the left, green at the right.
            let halves = image::RgbImage::from_fn(40, 20, |x, _| if x < 20 { [255, 0, 0].into() } else { [0, 255, 0].into() });
            let look = look::picture(&halves.into(), false);
            let (x, y, w, h) = (150.0, 70.0, look.width, look.height);
            let signed = Document::open(sign_it(&doc, &[stamp(1, x, y, look)]).unwrap()).unwrap();
            let seen = signed.draw(1, page.width).unwrap();
            let color = |x: f32, y: f32| {
                let at = (y as usize * seen.width + x as usize) * 4;
                [seen.rgba[at], seen.rgba[at + 1], seen.rgba[at + 2]]
            };
            assert_eq!(color(x + w * 0.25, y + h / 2.0), [255, 0, 0], "{turn}");
            assert_eq!(color(x + w * 0.75, y + h / 2.0), [0, 255, 0], "{turn}");
            assert_eq!(color(x - 4.0, y + h / 2.0), [255, 255, 255], "{turn}");
            assert_eq!(color(x + w * 0.25, y + h + 4.0), [255, 255, 255], "{turn}");
        }
    }

    #[test]
    fn refuses_what_it_cannot_sign() {
        assert_eq!(Document::open(b"hello".to_vec()).err(), Some(Problem::NotPdf));
        for (level, opens) in [(1, false), (2, true)] {
            let mut f = File::load_mem(&sample(0, true)).unwrap();
            let sig = f.add_object(dictionary! {
                "Reference" => vec![dictionary! { "TransformParams" => dictionary! { "P" => level } }.into()],
            });
            f.catalog_mut().unwrap().set("Perms", dictionary! { "DocMDP" => sig });
            let mut out = vec![];
            f.save_to(&mut out).unwrap();
            let doc = Document::open(out);
            assert_eq!(doc.is_ok(), opens);
            if let Ok(doc) = doc {
                let two = vec![stamp(0, 0.0, 0.0, look::text("a", Ink::Black)); 2];
                assert!(sign_it(&doc, &two[..1]).is_ok());
                assert_eq!(sign_it(&doc, &two).err(), Some(Problem::OnlySignature));
            }
        }
    }
}

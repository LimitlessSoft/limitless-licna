//! Checks the signatures in a PDF: whether the document is as it was signed,
//! who signed it, whether their certificate is from a qualified issuer in
//! Serbia, was valid and wasn't revoked.

use crate::der::{self, der, Part, BYTES, FIRST, INTEGER, NAME, SEQUENCE, SET};
use crate::later::{self, Later};
use crate::revoked::{self, Fetch, Kept, Revocation};
use crate::trust::{self, List, Proof, Role};
use crate::{net, Problem};
use bridge_core::card::{CardCert, KeySlot};
use bridge_core::crypto::Hash;
use bridge_core::CertInfo;
use lopdf::{Dictionary, Document as File};
use x509_parser::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whole {
    /// What was signed is as it was.
    Yes,
    /// It was changed, or the signature is not for it.
    No,
    /// The signature itself can't be read.
    Unreadable,
    /// Signed in a way this program doesn't know.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issuer {
    /// A qualified service on Serbia's list.
    Qualified(String),
    /// On the list, but not qualified at that time.
    Former(String),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Term {
    Valid,
    Expired,
    NotYet,
}

/// What the certificate says it makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Qualified certificate, and its key can't leave the card.
    QualifiedSignature,
    QualifiedSeal,
    /// Qualified certificate, but not said to be on a card.
    WithQualified,
    Other,
}

/// A mark by a service that says when something was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub time: i64,
    pub by: String,
    /// Made by a qualified service, and not changed.
    pub trusted: bool,
}

/// From best to worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Valid,
    /// Not proven either way.
    Unknown,
    Invalid,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Signature {
    pub cert: Option<CertInfo>,
    /// When it was signed, as the signer's computer said.
    pub claimed: Option<i64>,
    pub mark: Option<Mark>,
    pub whole: Whole,
    pub later: Later,
    /// The signer didn't allow what was done later.
    pub forbidden: bool,
    pub issuer: Issuer,
    pub term: Term,
    /// The certificate isn't for signing.
    pub misused: bool,
    /// Made with a hash that can be forged today.
    pub weak: bool,
    pub revocation: Revocation,
    pub kind: Kind,
}

impl Signature {
    fn unreadable() -> Self {
        Signature {
            cert: None,
            claimed: None,
            mark: None,
            whole: Whole::Unreadable,
            later: Later::Nothing,
            forbidden: false,
            issuer: Issuer::Unknown,
            term: Term::Valid,
            misused: false,
            weak: false,
            revocation: Revocation::Unchecked,
            kind: Kind::Other,
        }
    }

    /// Until when it is certain that the signature was there.
    pub fn proven(&self) -> Option<i64> {
        self.mark.as_ref().filter(|m| m.trusted).map(|m| m.time)
    }

    /// Revoked, and not certainly signed before that.
    pub fn is_revoked(&self) -> bool {
        matches!(self.revocation, Revocation::Revoked { since, .. } if self.proven().is_none_or(|t| t >= since))
    }

    pub fn verdict(&self) -> Verdict {
        let broken = matches!(self.whole, Whole::No | Whole::Unreadable);
        if broken || self.later == Later::Changed || self.forbidden || self.is_revoked() {
            return Verdict::Invalid;
        }
        let sure = self.whole == Whole::Yes
            && matches!(self.issuer, Issuer::Qualified(_))
            && self.term == Term::Valid
            && self.revocation != Revocation::Unchecked
            && !self.misused
            && !self.weak;
        if sure { Verdict::Valid } else { Verdict::Unknown }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// In the order they were put on the document.
    pub signatures: Vec<Signature>,
    /// The trusted list used, and whether there should be a newer one by now.
    pub list_issued: i64,
    pub list_old: bool,
}

/// Checks all signatures in a document, asking issuers about certificates.
pub fn verify(bytes: &[u8]) -> Result<Report, Problem> {
    verify_with(bytes, chrono::Utc::now().timestamp(), List::of_serbia(), &net::fetch)
}

pub fn verify_with(bytes: &[u8], now: i64, list: &List, fetch: Fetch) -> Result<Report, Problem> {
    let file = File::load_mem(bytes).map_err(|e| match e {
        lopdf::Error::InvalidPassword | lopdf::Error::Decryption(_) => Problem::Encrypted,
        _ => Problem::NotPdf,
    })?;
    let mut kept = kept_in(&file);
    let mut found: Vec<Found> = later::signatures(&file).into_iter().map(|d| Found::new(&file, d, bytes)).collect();
    if file.page_iter().next().is_none() {
        return Err(if file.trailer.get(b"Encrypt").is_ok_and(|e| !e.is_null()) { Problem::Encrypted } else { Problem::NotPdf });
    }
    found.sort_by_key(|f| f.end);
    for f in &found {
        if let Some(c) = &f.cms {
            kept.lists.extend(c.lists.iter().cloned());
            kept.answers.extend(c.answers.iter().cloned());
        }
    }
    // Marks for the whole document count for every signature before them.
    let marks: Vec<(usize, Mark)> = found
        .iter()
        .filter(|f| f.is_mark && f.whole == Whole::Yes)
        .filter_map(|f| Some((f.end, mark(f.cms.as_ref()?, &f.signed_parts(bytes)?, list)?)))
        .collect();
    let level = level(&file);
    let mut signatures = vec![];
    for (n, f) in found.iter().enumerate().filter(|(_, f)| !f.is_mark) {
        let Some(cms) = &f.cms else {
            signatures.push(Signature::unreadable());
            continue;
        };
        let own = cms.mark.as_ref().and_then(|m| mark(&Cms::read(m)?, &cms.signature, list));
        let after = marks.iter().filter(|(end, m)| *end > f.end && m.trusted).map(|(_, m)| m.clone());
        let mark = own.iter().filter(|m| m.trusted).cloned().chain(after).min_by_key(|m| m.time).or(own);
        let when = mark.as_ref().filter(|m| m.trusted).map_or(now, |m| m.time);
        // Only the first signature can say what may be done after it.
        let forbidden = n == 0
            && match level {
                Some(1) => f.later > Later::Signatures || found.iter().skip(1).any(|f| !f.is_mark),
                Some(2) => f.later > Later::Filled,
                _ => false,
            };
        signatures.push(Signature { mark, later: f.later, forbidden, whole: f.whole, claimed: cms.claimed.or(f.claimed), ..about(cms, when, now, list, &kept, fetch) });
    }
    Ok(Report { signatures, list_issued: list.issued, list_old: list.next < now })
}

/// What the author's certification allows, if there is one.
fn level(file: &File) -> Option<i64> {
    crate::pdf::changes_allowed(file)
}

/// Proofs kept in the document so that it can be checked later (PAdES LT).
fn kept_in(file: &File) -> Kept {
    let all = |key: &[u8]| -> Option<Vec<Vec<u8>>> {
        let dss = file.dereference(file.catalog().ok()?.get(b"DSS").ok()?).ok()?.1.as_dict().ok()?;
        let list = file.dereference(dss.get(key).ok()?).ok()?.1.as_array().ok()?;
        let one = |o| {
            let s = file.dereference(o).ok()?.1.as_stream().ok()?;
            s.decompressed_content().ok().or_else(|| Some(s.content.clone()))
        };
        Some(list.iter().filter_map(one).collect())
    };
    Kept { answers: all(b"OCSPs").unwrap_or_default(), lists: all(b"CRLs").unwrap_or_default() }
}

/// A signature in the file, and whether it is for what it says it is for.
struct Found {
    /// The parts of the file it is for: up to `gap`, and from the end of that
    /// to `end`.
    gap: (usize, usize),
    end: usize,
    cms: Option<Cms>,
    whole: Whole,
    later: Later,
    is_mark: bool,
    claimed: Option<i64>,
}

impl Found {
    fn new(file: &File, d: &Dictionary, bytes: &[u8]) -> Self {
        let name = |key: &[u8]| d.get(key).and_then(|o| file.dereference(o)).ok().and_then(|(_, o)| o.as_name().ok());
        let form = name(b"SubFilter").unwrap_or_default();
        let time = d.get(b"M").and_then(|o| file.dereference(o)).ok().and_then(|(_, o)| o.as_str().ok());
        let mut found = Found {
            gap: (0, 0),
            end: usize::MAX,
            cms: None,
            whole: Whole::Unreadable,
            later: Later::Nothing,
            is_mark: form == b"ETSI.RFC3161",
            claimed: time.and_then(pdf_time),
        };
        let Some((gap, end, contents)) = range(file, d, bytes) else { return found };
        (found.gap, found.end) = (gap, end);
        if form == b"adbe.x509.rsa_sha1" {
            found.whole = Whole::Unknown;
            return found;
        }
        let Some(cms) = Cms::read(&contents) else { return found };
        let Some(signed) = found.signed_parts(bytes) else { return found };
        found.whole = if found.is_mark {
            cms.proof(None)
        } else if form == b"adbe.pkcs7.sha1" {
            // The signature is for the hash of the document, which it carries.
            match &cms.content {
                Some(c) if *c == Hash::Sha1.digest(&signed) => cms.proof(None),
                _ => Whole::No,
            }
        } else {
            cms.proof(Some(&signed))
        };
        found.cms = Some(cms);
        if bytes[end..].iter().any(|b| !b.is_ascii_whitespace()) {
            // The version that was signed, against the one there is now.
            match File::load_mem(&bytes[..end]) {
                Ok(old) if later::was_in(&old, d, file) => found.later = later::compare(&old, file),
                _ => found.whole = Whole::No,
            }
        }
        found
    }

    fn signed_parts(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        Some([bytes.get(..self.gap.0)?, bytes.get(self.gap.1..self.end)?].concat())
    }
}

/// Which parts of the file are signed, and the signature between them. All of
/// the file up to some point has to be signed, except the signature itself:
/// otherwise something could be hidden in what is left out.
fn range(file: &File, d: &Dictionary, bytes: &[u8]) -> Option<((usize, usize), usize, Vec<u8>)> {
    let list = file.dereference(d.get(b"ByteRange").ok()?).ok()?.1.as_array().ok()?;
    let numbers: Option<Vec<usize>> = list.iter().map(|n| usize::try_from(n.as_i64().ok()?).ok()).collect();
    let [0, start, after, len] = numbers?[..] else { return None };
    let end = after.checked_add(len).filter(|e| *e <= bytes.len())?;
    let hex = bytes.get(start..after)?.strip_prefix(b"<")?.strip_suffix(b">")?;
    let digits: Option<Vec<u8>> = hex
        .iter()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| (*b as char).to_digit(16).map(|d| d as u8))
        .collect();
    let contents = digits?.chunks(2).map(|c| c[0] << 4 | c.get(1).copied().unwrap_or(0)).collect();
    Some(((start, after), end, contents))
}

/// As PDF writes it: D:20261228143000+01'00'
fn pdf_time(text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text).ok()?;
    let text = text.strip_prefix("D:").unwrap_or(text);
    let time = chrono::NaiveDateTime::parse_from_str(text.get(..14)?, "%Y%m%d%H%M%S").ok()?.and_utc().timestamp();
    let zone = &text[14..];
    let part = |at: usize| zone.get(at..at + 2).and_then(|n| n.parse::<i64>().ok()).unwrap_or(0);
    let away = part(1) * 3600 + part(4) * 60;
    Some(match zone.as_bytes().first() {
        Some(b'+') => time - away,
        Some(b'-') => time + away,
        _ => time,
    })
}

/// A signature in the form of RFC 5652, with what matters here.
struct Cms {
    cert: Vec<u8>,
    content: Option<Vec<u8>>,
    /// The kind of content, as named inside and as signed.
    content_kind: String,
    hash: Option<Hash>,
    /// What is signed instead of the content, in the form it is signed.
    attributes: Option<Vec<u8>>,
    digest: Option<Vec<u8>>,
    names_cert: bool,
    signed_kind: Option<String>,
    algorithm: Vec<u8>,
    signature: Vec<u8>,
    claimed: Option<i64>,
    mark: Option<Vec<u8>>,
    lists: Vec<Vec<u8>>,
    answers: Vec<Vec<u8>>,
}

/// The first value of an attribute.
fn attribute<'a>(all: Part<'a>, name: &str) -> Option<Part<'a>> {
    let one = all.parts().find(|a| a.parts().next().and_then(|n| n.name()).as_deref() == Some(name))?;
    one.parts().nth(1)?.parts().next()
}

impl Cms {
    fn read(data: &[u8]) -> Option<Self> {
        let data = der::with_lengths(data)?;
        let mut outer = der::one(&data, SEQUENCE)?.parts();
        if outer.tagged(NAME)?.name()? != "1.2.840.113549.1.7.2" {
            return None;
        }
        let mut p = outer.tagged(FIRST)?.parts().tagged(SEQUENCE)?.parts();
        p.tagged(INTEGER)?;
        p.tagged(SET)?;
        let mut inside = p.tagged(SEQUENCE)?.parts();
        let content_kind = inside.tagged(NAME)?.name()?;
        let content = inside.tagged(FIRST).and_then(|c| Some(c.parts().tagged(BYTES)?.body.to_vec()));
        let certs: Vec<&[u8]> = p.tagged(FIRST).iter().flat_map(|c| c.parts()).map(|c| c.all).collect();
        let mut lists: Vec<Vec<u8>> = p.tagged(FIRST + 1).iter().flat_map(|c| c.parts()).map(|c| c.all.to_vec()).collect();
        let mut signers = p.tagged(SET)?.parts();
        let mut s = signers.tagged(SEQUENCE)?.parts();
        // There can be only one in a PDF.
        if signers.next().is_some() {
            return None;
        }
        s.tagged(INTEGER)?;
        let who = s.next()?;
        let cert = certs.iter().find(|c| {
            let Ok((_, x)) = X509Certificate::from_der(c) else { return false };
            if who.tag == SEQUENCE {
                let mut w = who.parts();
                let issuer = w.next().is_some_and(|n| n.all == x.issuer().as_raw());
                return issuer && w.next().is_some_and(|n| n.body == x.raw_serial());
            }
            let key = x.extensions().iter().find_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0),
                _ => None,
            });
            key == Some(who.body)
        })?;
        let hash = der::hash(s.tagged(SEQUENCE)?);
        let signed = s.tagged(FIRST);
        let algorithm = s.tagged(SEQUENCE)?.all.to_vec();
        let signature = s.tagged(BYTES)?.body.to_vec();
        let unsigned = s.tagged(FIRST + 1);

        let get = |name: &str| signed.and_then(|a| attribute(a, name));
        let mut answers = vec![];
        if let Some(proofs) = get("1.2.840.113583.1.1.8") {
            for p in proofs.parts() {
                let all = p.parts().tagged(SEQUENCE).into_iter().flat_map(|l| l.parts()).map(|x| x.all.to_vec());
                match p.tag {
                    0xA0 => lists.extend(all),
                    0xA1 => answers.extend(all),
                    _ => {}
                }
            }
        }
        // The certificate can be named in the older way or the newer one.
        let named = |name: &str, usual: Hash| {
            let first = get(name)?.parts().next()?.parts().next()?;
            let mut p = first.parts();
            let hash = p.tagged(SEQUENCE).map_or(Some(usual), der::hash)?;
            Some(p.tagged(BYTES)?.body == hash.digest(cert))
        };
        let names_cert = [("1.2.840.113549.1.9.16.2.47", Hash::Sha256), ("1.2.840.113549.1.9.16.2.12", Hash::Sha1)]
            .iter()
            .all(|(name, usual)| get(name).is_none() || named(name, *usual) == Some(true));
        Some(Cms {
            cert: cert.to_vec(),
            content,
            content_kind,
            hash,
            attributes: signed.map(|a| der(SET, &[a.body])),
            digest: get("1.2.840.113549.1.9.4").map(|d| d.body.to_vec()),
            names_cert,
            signed_kind: get("1.2.840.113549.1.9.3").and_then(|k| k.name()),
            algorithm,
            signature,
            claimed: get("1.2.840.113549.1.9.5").and_then(|t| t.time()),
            mark: unsigned.and_then(|a| attribute(a, "1.2.840.113549.1.9.16.2.14")).map(|m| m.all.to_vec()),
            lists,
            answers,
        })
    }

    /// Whether the signature is for this content, or for the one inside.
    fn proof(&self, content: Option<&[u8]>) -> Whole {
        let Some(content) = content.or(self.content.as_deref()) else { return Whole::Unreadable };
        let Some(hash) = self.hash else { return Whole::Unknown };
        let data = match &self.attributes {
            Some(a) => {
                let fits = self.digest.as_deref() == Some(&hash.digest(content)[..])
                    && self.names_cert
                    && self.signed_kind.as_ref().is_none_or(|k| *k == self.content_kind);
                if !fits {
                    return Whole::No;
                }
                a
            }
            None => content,
        };
        let Some(algorithm) = der::one(&self.algorithm, SEQUENCE) else { return Whole::Unreadable };
        match trust::check(&self.cert, algorithm, Some(hash), data, &self.signature) {
            Proof::Good => Whole::Yes,
            Proof::Bad => Whole::No,
            Proof::Unknown => Whole::Unknown,
        }
    }
}

/// Reads a mark that says when `what` was signed (RFC 3161).
fn mark(cms: &Cms, what: &[u8], list: &List) -> Option<Mark> {
    let content = cms.content.as_deref()?;
    let mut p = der::one(content, SEQUENCE)?.parts();
    p.tagged(INTEGER)?;
    p.tagged(NAME)?;
    let mut print = p.tagged(SEQUENCE)?.parts();
    let hash = der::hash(print.tagged(SEQUENCE)?);
    let fits = hash.is_some_and(|h| print.next().is_some_and(|d| d.body == h.digest(what)));
    p.tagged(INTEGER)?;
    let time = p.tagged(0x18)?.time()?;
    let (_, x) = X509Certificate::from_der(&cms.cert).ok()?;
    let for_marks = matches!(x.extended_key_usage(), Ok(Some(e)) if e.value.time_stamping);
    let service = list.behind(&cms.cert, time, &[Role::Time]);
    let trusted = fits
        && for_marks
        && cms.content_kind == "1.2.840.113549.1.9.16.1.4"
        && cms.proof(None) == Whole::Yes
        && term(&x, time) == Term::Valid
        && service.is_some_and(|s| s.qualified_at(time));
    let own = x.issuer().iter_organization().next().and_then(|o| o.as_str().ok()).unwrap_or_default();
    Some(Mark { time, by: service.map_or(own, |s| &s.provider).to_owned(), trusted })
}

fn term(x: &X509Certificate, time: i64) -> Term {
    match x.validity() {
        v if time < v.not_before.timestamp() => Term::NotYet,
        v if time > v.not_after.timestamp() => Term::Expired,
        _ => Term::Valid,
    }
}

/// What there is to say about the signer's certificate.
fn about(cms: &Cms, when: i64, now: i64, list: &List, kept: &Kept, fetch: Fetch) -> Signature {
    let mut s = Signature::unreadable();
    let read = CertInfo::read(&CardCert { slot: KeySlot::Signature, der: cms.cert.clone(), key_fid: None, key_bits: 0 });
    s.cert = read.ok();
    s.weak = matches!(cms.hash, Some(Hash::Sha1 | Hash::Md5));
    let Ok((_, x)) = X509Certificate::from_der(&cms.cert) else { return s };
    s.term = term(&x, when);
    s.misused = matches!(x.key_usage(), Ok(Some(u)) if !u.value.digital_signature() && !u.value.non_repudiation());
    let Some(service) = list.behind(&cms.cert, when, &[Role::Issuer]) else { return s };
    let qualified = service.qualified_at(when);
    s.issuer = if qualified { Issuer::Qualified(service.provider.clone()) } else { Issuer::Former(service.provider.clone()) };
    s.revocation = revoked::check(&cms.cert, &service.cert, when, now, kept, fetch);
    if qualified {
        s.kind = kind(&x);
    }
    s
}

/// The statements only qualified certificates have (ETSI EN 319 412-5).
fn kind(x: &X509Certificate) -> Kind {
    let is = |e: &&X509Extension| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.3";
    let Some(all) = x.extensions().iter().find(is).and_then(|e| der::one(e.value, SEQUENCE)) else { return Kind::Other };
    let find = |name: &str| all.parts().find(|s| s.parts().next().and_then(|n| n.name()).as_deref() == Some(name));
    if find("0.4.0.1862.1.1").is_none() {
        return Kind::Other;
    }
    let types = find("0.4.0.1862.1.6").and_then(|s| s.parts().nth(1));
    let seal = types.is_some_and(|t| t.parts().any(|n| n.name().as_deref() == Some("0.4.0.1862.1.6.2")));
    match (find("0.4.0.1862.1.4").is_some(), seal) {
        (true, false) => Kind::QualifiedSignature,
        (true, true) => Kind::QualifiedSeal,
        (false, _) => Kind::WithQualified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::NULL;
    use crate::look::{self, Ink};
    use crate::pdf::tests::{card, sample, sign_as, stamp};
    use crate::trust::Service;
    use crate::Document;
    use lopdf::{dictionary, IncrementalDocument, Stream};
    use rcgen::{
        CertificateParams, CertificateRevocationListParams, CrlDistributionPoint, CustomExtension, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams,
        SerialNumber, SigningKey,
    };

    const LIST_AT: &str = "http://ca.example/list.crl";
    const ASK_AT: &str = "http://ca.example/ocsp";
    const DAY: i64 = 24 * 60 * 60;

    /// An issuer with one certificate, for the pretend card's key.
    struct Office {
        issuer: rcgen::Issuer<'static, KeyPair>,
        cert: Vec<u8>,
        person: CertInfo,
        list: List,
        now: i64,
    }

    fn date(t: i64) -> ::time::OffsetDateTime {
        ::time::OffsetDateTime::from_unix_timestamp(t).unwrap()
    }

    fn custom(oid: &[u64], content: Vec<u8>) -> CustomExtension {
        CustomExtension::from_oid_content(oid, content)
    }

    fn oid(body: &[u8]) -> Vec<u8> {
        der(NAME, &[body])
    }

    impl Office {
        fn new() -> Self {
            let now = chrono::Utc::now().timestamp();
            let mut p = CertificateParams::default();
            p.distinguished_name.push(DnType::CommonName, "Izdavalac");
            p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let cert = p.self_signed(&key).unwrap().der().to_vec();
            let issuer = rcgen::Issuer::new(p, key);

            let mut p = CertificateParams::default();
            p.distinguished_name.push(DnType::CommonName, "ANA ANIĆ 123");
            (p.not_before, p.not_after) = (date(now - 100 * DAY), date(now + 100 * DAY));
            p.serial_number = Some(SerialNumber::from(77u64));
            p.key_usages = vec![KeyUsagePurpose::ContentCommitment];
            p.crl_distribution_points = vec![CrlDistributionPoint { uris: vec![LIST_AT.into()] }];
            let says = |n: u8| der(SEQUENCE, &[&oid(&[4, 0, 0x8E, 0x46, 1, n])]);
            p.custom_extensions = vec![
                custom(&[1, 3, 6, 1, 5, 5, 7, 1, 3], der(SEQUENCE, &[&says(1), &says(4)])),
                custom(
                    &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                    der(SEQUENCE, &[&der(SEQUENCE, &[&oid(&[0x2B, 6, 1, 5, 5, 7, 0x30, 1]), &der(0x86, &[ASK_AT.as_bytes()])])]),
                ),
            ];
            let (_, x) = X509Certificate::from_der(&card().1.der).unwrap();
            let key = rcgen::SubjectPublicKeyInfo::from_der(x.public_key().raw).unwrap();
            let person = p.signed_by(&key, &issuer).unwrap().der().to_vec();
            let person =
                CertInfo::read(&CardCert { slot: KeySlot::Signature, der: person, key_fid: None, key_bits: 2048 }).unwrap();
            let service = |role, cert: &Vec<u8>| Service {
                role,
                provider: "Pošta".into(),
                periods: vec![(0, true)],
                cert: cert.clone(),
            };
            let services = vec![service(Role::Issuer, &cert), service(Role::Time, &cert)];
            Office { issuer, person, list: List { number: 1, issued: now, next: now + DAY, services }, cert, now }
        }

        fn sign(&self, bytes: Vec<u8>, stamps: usize) -> Vec<u8> {
            let look = look::text("Ana", Ink::Black);
            let stamps: Vec<_> = (0..stamps).map(|n| stamp(0, 20.0, 40.0 * n as f32, look.clone())).collect();
            sign_as(&Document::open(bytes).unwrap(), &stamps, &self.person).unwrap()
        }

        fn revoked(&self, all: &[(u64, i64, RevocationReason)]) -> Vec<u8> {
            let one = |(serial, since, reason): &(u64, i64, RevocationReason)| RevokedCertParams {
                serial_number: SerialNumber::from(*serial),
                revocation_time: date(*since),
                reason_code: Some(*reason),
                invalidity_date: None,
            };
            let list = CertificateRevocationListParams {
                this_update: date(self.now - 60),
                next_update: date(self.now + DAY),
                crl_number: SerialNumber::from(1u64),
                issuing_distribution_point: None,
                revoked_certs: all.iter().map(one).collect(),
                key_identifier_method: KeyIdMethod::Sha256,
            };
            list.signed_by(&self.issuer).unwrap().der().to_vec()
        }

        /// What this office answers when asked about the certificate.
        fn answer(&self, status: Vec<u8>, by: &KeyPair) -> Vec<u8> {
            let (_, x) = X509Certificate::from_der(&self.cert).unwrap();
            let sha1 = der(SEQUENCE, &[&oid(&[0x2B, 0x0E, 3, 2, 0x1A]), NULL]);
            let hash = |d: &[u8]| der(BYTES, &[&Hash::Sha1.digest(d)]);
            let key = hash(&x.public_key().subject_public_key.data);
            let id = der(SEQUENCE, &[&sha1, &hash(x.subject().as_raw()), &key, &der(INTEGER, &[&[77]])]);
            let one = der(SEQUENCE, &[&id, &status, &time(self.now)]);
            let data = der(SEQUENCE, &[&der(FIRST + 2, &[&key]), &time(self.now), &der(SEQUENCE, &[&one])]);
            let basic = der(SEQUENCE, &[&data, &ecdsa(), &der(der::BITS, &[&[0], &by.sign(&data).unwrap()])]);
            let kind = oid(&[0x2B, 6, 1, 5, 5, 7, 0x30, 1, 1]);
            der(SEQUENCE, &[&[0x0A, 1, 0], &der(FIRST, &[&der(SEQUENCE, &[&kind, &der(BYTES, &[&basic])])])])
        }

        /// A mark for something, made at a time by a service of this office.
        fn mark(&self, what: &[u8], at: i64) -> Vec<u8> {
            let mut p = CertificateParams::default();
            p.distinguished_name.push(DnType::CommonName, "Žig");
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::TimeStamping];
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let cert = p.signed_by(&key, &self.issuer).unwrap().der().to_vec();
            let (_, x) = X509Certificate::from_der(&cert).unwrap();
            let sha256 = der(SEQUENCE, &[&oid(&[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1])]);
            let pkcs = |rest: &[u8]| oid(&[&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1][..], rest].concat());
            let print = der(SEQUENCE, &[&sha256, &der(BYTES, &[&Hash::Sha256.digest(what)])]);
            let info = der(SEQUENCE, &[&[2, 1, 1], &oid(&[0x2A, 3]), &print, &[2, 1, 9], &time(at)]);
            let kind = pkcs(&[9, 16, 1, 4]);
            let attribute = |name: Vec<u8>, value: &[u8]| der(SEQUENCE, &[&name, &der(SET, &[value])]);
            let digest = der(BYTES, &[&Hash::Sha256.digest(&info)]);
            let signed = [attribute(pkcs(&[9, 3]), &kind), attribute(pkcs(&[9, 4]), &digest)].concat();
            let signature = key.sign(&der(SET, &[&signed])).unwrap();
            let who = der(SEQUENCE, &[x.issuer().as_raw(), &der(INTEGER, &[x.raw_serial()])]);
            let signer =
                der(SEQUENCE, &[&[2, 1, 1], &who, &sha256, &der(FIRST, &[&signed]), &ecdsa(), &der(BYTES, &[&signature])]);
            let content = der(SEQUENCE, &[&kind, &der(FIRST, &[&der(BYTES, &[&info])])]);
            let body = [&[2, 1, 3][..], &der(SET, &[&sha256]), &content, &der(FIRST, &[&cert]), &der(SET, &[&signer])].concat();
            der(SEQUENCE, &[&pkcs(&[7, 2]), &der(FIRST, &[&der(SEQUENCE, &[&body])])])
        }

        fn check_at(&self, bytes: &[u8], now: i64, fetch: Fetch) -> Vec<Signature> {
            verify_with(bytes, now, &self.list, fetch).unwrap().signatures
        }

        fn check(&self, bytes: &[u8]) -> Vec<Signature> {
            let list = self.revoked(&[(76, self.now - DAY, RevocationReason::KeyCompromise)]);
            self.check_at(bytes, self.now, &|place, _| (place == LIST_AT).then(|| list.clone()))
        }
    }

    fn time(t: i64) -> Vec<u8> {
        der(0x18, &[chrono::DateTime::from_timestamp(t, 0).unwrap().format("%Y%m%d%H%M%SZ").to_string().as_bytes()])
    }

    fn ecdsa() -> Vec<u8> {
        der(SEQUENCE, &[&oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2])])
    }

    /// Puts another signature in place of the last one in the file.
    fn with_contents(bytes: &[u8], change: impl Fn(Vec<u8>) -> Vec<u8>) -> Vec<u8> {
        let file = File::load_mem(bytes).unwrap();
        let all = later::signatures(&file);
        let ((start, after), _, old) = all.iter().filter_map(|d| range(&file, d, bytes)).max_by_key(|r| r.1).unwrap();
        let text = bridge_core::cert::hex(&change(der::one(&old, SEQUENCE).unwrap().all.to_vec()), "");
        let mut out = bytes.to_vec();
        out[start + 1..after - 1].fill(b'0');
        out[start + 1..start + 1 + text.len()].copy_from_slice(text.as_bytes());
        out
    }

    fn with_mark(office: &Office, bytes: &[u8], at: i64) -> Vec<u8> {
        with_contents(bytes, |old| {
            let signature = Cms::read(&old).unwrap().signature;
            let name = oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 16, 2, 14]);
            let unsigned = der(FIRST + 1, &[&der(SEQUENCE, &[&name, &der(SET, &[&office.mark(&signature, at)])])]);
            // The signer is the last part, and the signature the last in that.
            let outer: Vec<_> = der::one(&old, SEQUENCE).unwrap().parts().collect();
            let body = outer[1].parts().next().unwrap();
            let mut parts: Vec<Vec<u8>> = body.parts().map(|p| p.all.to_vec()).collect();
            let last = parts.pop().unwrap();
            let signer = der::one(&last, SET).unwrap().parts().next().unwrap();
            parts.push(der(SET, &[&der(SEQUENCE, &[signer.body, &unsigned])]));
            der(SEQUENCE, &[outer[0].all, &der(FIRST, &[&der(SEQUENCE, &[&parts.concat()])])])
        })
    }

    /// Changes a document the way programs do, by adding to its end.
    fn add(bytes: &[u8], change: impl FnOnce(&mut IncrementalDocument)) -> Vec<u8> {
        let mut file = IncrementalDocument::create_from(bytes.to_vec(), File::load_mem(bytes).unwrap());
        change(&mut file);
        let mut out = vec![];
        file.save_to(&mut out).unwrap();
        assert!(out.starts_with(bytes));
        out
    }

    #[test]
    fn good_and_changed() {
        let o = Office::new();
        let signed = o.sign(sample(0, true), 1);
        let s = &o.check(&signed)[0];
        assert_eq!(s.verdict(), Verdict::Valid, "{s:?}");
        assert_eq!((s.whole, s.later, s.kind), (Whole::Yes, Later::Nothing, Kind::QualifiedSignature));
        assert_eq!(s.issuer, Issuer::Qualified("Pošta".into()));
        assert_eq!(s.cert.as_ref().unwrap().subject, "ANA ANIĆ 123");
        assert!((s.claimed.unwrap() - o.now).abs() < 60 && s.mark.is_none());
        assert!(o.check(&sample(0, true)).is_empty());

        // 0.9 becomes 0.1: another shade of gray on the page.
        let at = signed.windows(5).position(|w| w == b"0.9 g").unwrap();
        let mut other = signed.clone();
        other[at + 2] = b'1';
        assert_eq!((o.check(&other)[0].whole, o.check(&other)[0].verdict()), (Whole::No, Verdict::Invalid));

        // The same signature without lengths, as some programs write it.
        let ber = with_contents(&signed, |old| {
            let parts: Vec<_> = der::one(&old, SEQUENCE).unwrap().parts().collect();
            [&[0x30, 0x80][..], parts[0].all, &[0xA0, 0x80], parts[1].body, &[0; 4]].concat()
        });
        assert_eq!(o.check(&ber)[0].verdict(), Verdict::Valid);
        let junk = with_contents(&signed, |old| old[..old.len() / 2].to_vec());
        assert_eq!((o.check(&junk)[0].whole, o.check(&junk)[0].verdict()), (Whole::Unreadable, Verdict::Invalid));
    }

    /// Nothing can be left out of what is signed except the signature.
    #[test]
    fn holes_are_refused() {
        let o = Office::new();
        let signed = o.sign(sample(0, true), 0);
        let file = File::load_mem(&signed).unwrap();
        let d = later::signatures(&file)[0].clone();
        let r: Vec<i64> = d.get(b"ByteRange").unwrap().as_array().unwrap().iter().map(|n| n.as_i64().unwrap()).collect();
        assert!(range(&file, &d, &signed).is_some());
        for bad in [
            [r[0], r[1] - 9, r[2], r[3]],
            [r[0], r[1], r[2] + 9, r[3] - 9],
            [1, r[1], r[2], r[3]],
            [r[0], r[1], r[2], r[3] + 1],
            [r[0], r[2], r[1], r[3]],
            [r[0], r[1], r[2], i64::MAX],
        ] {
            let mut d = d.clone();
            d.set("ByteRange", bad.map(lopdf::Object::Integer).to_vec());
            assert!(range(&file, &d, &signed).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn certificates() {
        let o = Office::new();
        let signed = o.sign(sample(0, true), 1);
        let nobody: Fetch = &|_, _| None;
        let s = &o.check_at(&signed, o.now, nobody)[0];
        assert_eq!((s.revocation, s.verdict()), (Revocation::Unchecked, Verdict::Unknown));

        for (reason, hold) in [(RevocationReason::KeyCompromise, false), (RevocationReason::CertificateHold, true)] {
            let list = o.revoked(&[(77, o.now - DAY, reason)]);
            let s = &o.check_at(&signed, o.now, &|_, ask| ask.is_none().then(|| list.clone()))[0];
            assert_eq!(s.revocation, Revocation::Revoked { since: o.now - DAY, hold });
            assert_eq!(s.verdict(), Verdict::Invalid);
        }
        // A list somebody else made, or an old one, says nothing.
        let other = Office::new().revoked(&[]);
        assert_eq!(o.check_at(&signed, o.now, &|_, _| Some(other.clone()))[0].revocation, Revocation::Unchecked);
        let old = o.revoked(&[]);
        assert_eq!(o.check_at(&signed, o.now + 9 * DAY, &|_, _| Some(old.clone()))[0].revocation, Revocation::Unchecked);

        // Expired by now, and nothing proves when it was signed.
        let s = &o.check_at(&signed, o.now + 101 * DAY, nobody)[0];
        assert_eq!((s.term, s.verdict()), (Term::Expired, Verdict::Unknown));

        let mut stranger = Office::new();
        stranger.now = o.now;
        let s = &stranger.check(&signed)[0];
        assert_eq!((&s.issuer, s.whole, s.verdict()), (&Issuer::Unknown, Whole::Yes, Verdict::Unknown));
        let mut former = Office::new();
        former.list.services = o.list.services.clone();
        former.list.services[0].periods = vec![(0, true), (o.now - DAY, false)];
        let s = &former.check_at(&signed, o.now, nobody)[0];
        assert_eq!((&s.issuer, s.verdict()), (&Issuer::Former("Pošta".into()), Verdict::Unknown));
    }

    #[test]
    fn answers() {
        let o = Office::new();
        let signed = o.sign(sample(0, true), 0);
        let since = der(FIRST + 1, &[&time(o.now - DAY), &der(FIRST, &[&[0x0A, 1, 6]])]);
        let key = o.issuer.key();
        let ask = |answer: Vec<u8>| {
            let s = o.check_at(&signed, o.now, &|place, asked| {
                // The question names the certificate by its number.
                assert!(place != ASK_AT || asked.unwrap().ends_with(&[INTEGER, 1, 77]));
                (place == ASK_AT).then(|| answer.clone())
            });
            (s[0].revocation, s[0].verdict())
        };
        assert_eq!(ask(o.answer(vec![0x80, 0], key)), (Revocation::Good { at: o.now }, Verdict::Valid));
        let hold = Revocation::Revoked { since: o.now - DAY, hold: true };
        assert_eq!(ask(o.answer(since, key)), (hold, Verdict::Invalid));
        assert_eq!(ask(o.answer(vec![0x82, 0], key)).0, Revocation::Unchecked);
        assert_eq!(ask(o.answer(vec![0x80, 0], &KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap())).0, Revocation::Unchecked);
    }

    /// A mark proves the signature is older than what happened later.
    #[test]
    fn marks() {
        let o = Office::new();
        let signed = o.sign(sample(0, true), 0);
        let marked = with_mark(&o, &signed, o.now - 2 * DAY);
        let list = o.revoked(&[(77, o.now - DAY, RevocationReason::KeyCompromise)]);
        let fetch: Fetch = &|_, ask| ask.is_none().then(|| list.clone());
        let s = &o.check_at(&marked, o.now, fetch)[0];
        assert_eq!(s.mark, Some(Mark { time: o.now - 2 * DAY, by: "Pošta".into(), trusted: true }));
        assert_eq!((s.is_revoked(), s.verdict()), (false, Verdict::Valid));
        // Marked only after the certificate was revoked.
        let late = with_mark(&o, &signed, o.now - 60);
        assert_eq!(o.check_at(&late, o.now, fetch)[0].verdict(), Verdict::Invalid);
        // A mark by a service nobody vouches for proves nothing.
        let theirs = with_mark(&Office::new(), &signed, o.now - 2 * DAY);
        let s = &o.check_at(&theirs, o.now, fetch)[0];
        assert_eq!((s.mark.as_ref().unwrap().trusted, s.verdict()), (false, Verdict::Invalid));

        // Years later, with the proofs kept in the document.
        let list = o.revoked(&[]);
        let kept = add(&with_mark(&o, &signed, o.now), |f| {
            let root = f.get_prev_documents().trailer.get(b"Root").unwrap().as_reference().unwrap();
            f.opt_clone_object_to_new_document(root).unwrap();
            let list = f.new_document.add_object(Stream::new(Dictionary::new(), list));
            let dss = dictionary! { "CRLs" => vec![list.into()] };
            f.new_document.get_dictionary_mut(root).unwrap().set("DSS", dss);
        });
        let s = &o.check_at(&kept, o.now + 3000 * DAY, &|_, _| None)[0];
        assert_eq!((s.later, s.term, s.verdict()), (Later::Signatures, Term::Valid, Verdict::Valid), "{s:?}");
    }

    #[test]
    fn what_was_done_later() {
        let o = Office::new();
        let one = o.sign(sample(0, true), 1);
        let laters = |bytes: &[u8]| o.check(bytes).iter().map(|s| (s.later, s.verdict())).collect::<Vec<_>>();
        let last = (Later::Nothing, Verdict::Valid);
        assert_eq!(laters(&o.sign(one.clone(), 0)), [(Later::Signatures, Verdict::Valid), last]);
        assert_eq!(laters(&o.sign(one.clone(), 1)), [(Later::Signatures, Verdict::Valid), last]);
        assert_eq!(laters(&o.sign(one.clone(), 2)), [(Later::Added, Verdict::Valid), last]);

        let page = |f: &IncrementalDocument| f.get_prev_documents().page_iter().next().unwrap();
        let draw = |f: &mut IncrementalDocument, text: &[u8]| {
            f.new_document.add_object(Stream::new(Dictionary::new(), text.to_vec()))
        };
        // Other content, or the old content under the same number.
        let other = add(&one, |f| {
            let page = page(f);
            f.opt_clone_object_to_new_document(page).unwrap();
            let new = draw(f, b"1 0 0 rg 0 0 500 500 re f");
            f.new_document.get_dictionary_mut(page).unwrap().set("Contents", new);
        });
        assert_eq!(laters(&other), [(Later::Changed, Verdict::Invalid)]);
        let under = add(&one, |f| {
            let page = page(f);
            let old = f.get_prev_documents().get_dictionary(page).unwrap().get(b"Contents").unwrap().as_reference().unwrap();
            let new = Stream::new(Dictionary::new(), b"1 0 0 rg 0 0 500 500 re f".to_vec());
            f.new_document.objects.insert(old, new.into());
        });
        assert_eq!(laters(&under), [(Later::Changed, Verdict::Invalid)]);
        // Somebody else's signature in a new field, or with other words beside it.
        for copy in [true, false] {
            let forged = add(&one, |f| {
                let old = f.get_prev_documents();
                let (field, d) = later::fields(old).into_iter().next().unwrap();
                let signature = d.get(b"V").unwrap().as_reference().unwrap();
                let mut d = old.get_dictionary(signature).unwrap().clone();
                d.set("Name", lopdf::text_string("Petar"));
                if !copy {
                    f.new_document.objects.insert(signature, d.into());
                    return;
                }
                let d = f.new_document.add_object(d);
                f.opt_clone_object_to_new_document(field).unwrap();
                f.new_document.get_dictionary_mut(field).unwrap().set("V", d);
            });
            let s = &o.check(&forged)[0];
            assert_eq!((s.whole, s.verdict()), (Whole::No, Verdict::Invalid));
        }
        // Signing again doesn't hide it.
        let again = laters(&o.sign(other, 0));
        assert_eq!(again, [(Later::Changed, Verdict::Invalid), last]);
        // A changed size on the parent of all pages.
        let size = add(&one, |f| {
            let page = page(f);
            f.opt_clone_object_to_new_document(page).unwrap();
            f.new_document.get_dictionary_mut(page).unwrap().set("CropBox", vec![0.into(), 0.into(), 50.into(), 50.into()]);
        });
        assert_eq!(laters(&size), [(Later::Changed, Verdict::Invalid)]);
    }

    #[test]
    fn times_in_documents() {
        assert_eq!(pdf_time(b"D:19700101010000+01'00'"), Some(0));
        assert_eq!(pdf_time(b"D:19700101000001Z"), Some(1));
        assert_eq!(pdf_time(b"D:1970"), None);
    }
}

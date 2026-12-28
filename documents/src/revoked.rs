//! Whether a certificate was revoked: asked of its issuer (OCSP, RFC 6960), or
//! looked up in the issuer's list (CRL, RFC 5280).

use crate::der::{self, der, Part, Parts, BYTES, FIRST, INTEGER, NAME, NULL, SEQUENCE};
use crate::trust::signed_by;
use bridge_core::crypto::Hash;
use x509_parser::prelude::*;

const SHA1: &[u8] = &[0x06, 5, 0x2B, 0x0E, 3, 2, 0x1A];
/// Clocks differ a little.
const SLACK: i64 = 10 * 60;
const DAY: i64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// Not revoked, as the issuer said at this time.
    Good { at: i64 },
    /// `hold`: only suspended, and may be good again.
    Revoked { since: i64, hold: bool },
    /// The issuer couldn't be asked.
    Unchecked,
}

/// Gets an address, or sends it something if there is anything to send.
pub type Fetch<'a> = &'a dyn Fn(&str, Option<&[u8]>) -> Option<Vec<u8>>;

/// Answers that came with the document.
#[derive(Default, Clone)]
pub struct Kept {
    pub answers: Vec<Vec<u8>>,
    pub lists: Vec<Vec<u8>>,
}

/// What an issuer said, and between which times it holds.
struct Said {
    from: i64,
    until: i64,
    what: Revocation,
}

/// `when` the certificate was used, as far as that is certain; else now. The
/// issuer has to be a trusted one: the addresses asked are from its certificate.
pub fn check(cert: &[u8], issuer: &[u8], when: i64, now: i64, kept: &Kept, fetch: Fetch) -> Revocation {
    let Some(asked) = Asked::new(cert, issuer) else { return Revocation::Unchecked };
    let holds = |s: &Said| s.from <= now + SLACK && s.until >= when;
    // Issuers stop answering for certificates that have expired.
    if asked.expires > now {
        let fresh = |s: &Said| s.from <= now + SLACK && s.until + SLACK >= now;
        for place in &asked.answers {
            let said = fetch(place, Some(&asked.question())).and_then(|a| asked.answer(&a));
            if let Some(s) = said.filter(fresh) {
                return s.what;
            }
        }
        for place in &asked.lists {
            let said = fetch(place, None).and_then(|l| asked.list(&l, true));
            if let Some(s) = said.filter(fresh) {
                return s.what;
            }
        }
    }
    let answers = kept.answers.iter().filter_map(|a| asked.answer(a));
    let all = answers.chain(kept.lists.iter().filter_map(|l| asked.list(l, false)));
    all.filter(holds).max_by_key(|s| s.from).map_or(Revocation::Unchecked, |s| s.what)
}

struct Asked<'a> {
    issuer: &'a [u8],
    issuer_name: Vec<u8>,
    issuer_key: Vec<u8>,
    serial: Vec<u8>,
    expires: i64,
    /// Where to ask, and where the lists are.
    answers: Vec<String>,
    lists: Vec<String>,
}

fn web(name: &GeneralName) -> Option<String> {
    match name {
        GeneralName::URI(u) if u.starts_with("http://") || u.starts_with("https://") => Some(u.replace(' ', "%20")),
        _ => None,
    }
}

impl<'a> Asked<'a> {
    fn new(cert: &[u8], issuer: &'a [u8]) -> Option<Self> {
        let (_, x) = X509Certificate::from_der(cert).ok()?;
        let (_, by) = X509Certificate::from_der(issuer).ok()?;
        let (mut answers, mut lists) = (vec![], vec![]);
        for e in x.extensions() {
            match e.parsed_extension() {
                ParsedExtension::AuthorityInfoAccess(a) => {
                    let ocsp = a.accessdescs.iter().filter(|d| d.access_method.to_id_string() == "1.3.6.1.5.5.7.48.1");
                    answers.extend(ocsp.filter_map(|d| web(&d.access_location)));
                }
                ParsedExtension::CRLDistributionPoints(all) => {
                    for p in all.iter() {
                        if let Some(DistributionPointName::FullName(names)) = &p.distribution_point {
                            lists.extend(names.iter().filter_map(web));
                        }
                    }
                }
                _ => {}
            }
        }
        Some(Asked {
            issuer,
            issuer_name: by.subject().as_raw().to_vec(),
            issuer_key: by.public_key().subject_public_key.data.to_vec(),
            serial: x.raw_serial().to_vec(),
            expires: x.validity().not_after.timestamp(),
            answers,
            lists,
        })
    }

    fn question(&self) -> Vec<u8> {
        let id = der(
            SEQUENCE,
            &[
                &der(SEQUENCE, &[SHA1, NULL]),
                &der(BYTES, &[&Hash::Sha1.digest(&self.issuer_name)]),
                &der(BYTES, &[&Hash::Sha1.digest(&self.issuer_key)]),
                &der(INTEGER, &[&self.serial]),
            ],
        );
        // One request, in a list of requests, in the part that could be signed.
        [SEQUENCE; 4].iter().fold(id, |inside, tag| der(*tag, &[&inside]))
    }

    fn is_mine(&self, id: Part) -> Option<bool> {
        let mut p = id.parts();
        let hash = der::hash(p.tagged(SEQUENCE)?)?;
        let (name, key, serial) = (p.tagged(BYTES)?, p.tagged(BYTES)?, p.tagged(INTEGER)?);
        let same = name.body == hash.digest(&self.issuer_name) && key.body == hash.digest(&self.issuer_key);
        Some(same && serial.body == self.serial)
    }

    fn answer(&self, data: &[u8]) -> Option<Said> {
        let mut whole = der::one(data, SEQUENCE)?.parts();
        if whole.tagged(0x0A)?.body != [0] {
            return None;
        }
        let mut kind = whole.tagged(FIRST)?.parts().tagged(SEQUENCE)?.parts();
        if kind.tagged(NAME)?.name()? != "1.3.6.1.5.5.7.48.1.1" {
            return None;
        }
        let basic = der::one(kind.tagged(BYTES)?.body, SEQUENCE)?;
        if !signed_by(basic.all, self.issuer) && !self.signed_for_issuer(basic) {
            return None;
        }
        let mut said = basic.parts().tagged(SEQUENCE)?.parts();
        said.tagged(FIRST);
        said.next()?; // who answers
        said.tagged(0x18)?;
        let mine = said.tagged(SEQUENCE)?.parts().find(|s| {
            s.parts().next().and_then(|id| self.is_mine(id)) == Some(true)
        })?;
        let mut one = mine.parts().skip(1);
        let status = one.next()?;
        let from = one.next()?.time()?;
        let next = one.next().filter(|p| p.tag == FIRST).and_then(|p| p.parts().next()?.time());
        let what = match status.tag {
            0x80 => Revocation::Good { at: from },
            0xA1 => {
                let mut p = status.parts();
                let since = p.next()?.time()?;
                let reason = p.tagged(FIRST).and_then(|r| r.parts().next());
                Revocation::Revoked { since, hold: reason.is_some_and(|r| r.body == [6]) }
            }
            _ => return None,
        };
        Some(Said { from, until: next.unwrap_or(from + DAY), what })
    }

    /// Issuers may let another certificate of theirs give the answers.
    fn signed_for_issuer(&self, basic: Part) -> bool {
        let certs = basic.parts().nth(3).filter(|p| p.tag == FIRST).and_then(|p| p.parts().next());
        certs.into_iter().flat_map(|c| c.parts()).any(|c| {
            let answers = X509Certificate::from_der(c.all).is_ok_and(|(_, x)| {
                matches!(x.extended_key_usage(), Ok(Some(e)) if e.value.ocsp_signing)
            });
            answers && signed_by(c.all, self.issuer) && signed_by(basic.all, c.all)
        })
    }

    /// `mine`: the list is from the address in the certificate, so it is the
    /// one with this certificate also if the issuer has several.
    fn list(&self, data: &[u8], mine: bool) -> Option<Said> {
        let data = plain(data)?;
        let whole = der::one(&data, SEQUENCE)?;
        let mut p = whole.parts().tagged(SEQUENCE)?.parts();
        p.tagged(INTEGER);
        p.tagged(SEQUENCE)?;
        if p.tagged(SEQUENCE)?.all != self.issuer_name || !signed_by(whole.all, self.issuer) {
            return None;
        }
        let from = p.next()?.time()?;
        let mut after = p;
        let until = after.next().and_then(|t| t.time());
        if until.is_some() {
            p = after;
        }
        let revoked = p.tagged(SEQUENCE);
        let extensions = p.tagged(FIRST).and_then(|e| e.parts().tagged(SEQUENCE));
        for e in extensions.iter().flat_map(|e| e.parts()) {
            let value = e.parts().last()?;
            match e.parts().next()?.name()?.as_str() {
                // Only what changed since another list.
                "2.5.29.27" => return None,
                // Only some certificates, or only some reasons.
                "2.5.29.28" => {
                    let limits = der::one(value.body, SEQUENCE)?;
                    let fits = |l: Part| match l.tag {
                        0xA0 => mine,
                        0x81 => true,
                        _ => l.body == [0],
                    };
                    if !limits.parts().all(fits) {
                        return None;
                    }
                }
                _ => {}
            }
        }
        let mut what = Revocation::Good { at: from };
        for entry in revoked.iter().flat_map(|r| r.parts()) {
            let mut e = entry.parts();
            if e.tagged(INTEGER)?.body != self.serial {
                continue;
            }
            let since = e.next()?.time()?;
            let reason = e.tagged(SEQUENCE).and_then(|all| {
                let reason = all.parts().find(|x| x.parts().next().and_then(|n| n.name()).as_deref() == Some("2.5.29.21"))?;
                Parts(reason.parts().last()?.body).next()?.body.first().copied()
            });
            // 8 takes it off the list again.
            if reason != Some(8) {
                what = Revocation::Revoked { since, hold: reason == Some(6) };
            }
        }
        Some(Said { from, until: until.unwrap_or(from + DAY), what })
    }
}

/// Some servers give the list as text.
fn plain(data: &[u8]) -> Option<Vec<u8>> {
    if !data.starts_with(b"-----BEGIN") {
        return Some(data.to_vec());
    }
    use base64::Engine;
    let text = std::str::from_utf8(data).ok()?;
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

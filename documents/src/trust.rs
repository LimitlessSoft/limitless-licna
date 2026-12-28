//! Who issues qualified certificates in Serbia: the ministry's trusted list,
//! made smaller by `scripts/update-trusted-list.py`.

use crate::der::{self, Part, BITS, SEQUENCE};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bridge_core::crypto::{self, Algorithm, Hash};
use bridge_core::ec::{self, Curve};
use serde::Deserialize;
use std::sync::OnceLock;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Issues certificates to people and companies.
    Issuer,
    /// Says when something was signed.
    Time,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Service {
    #[serde(rename = "kind")]
    pub role: Role,
    pub provider: String,
    /// Since when it was, or was not, a qualified service; oldest first.
    pub periods: Vec<(i64, bool)>,
    #[serde(deserialize_with = "bytes")]
    pub cert: Vec<u8>,
}

impl Service {
    pub fn qualified_at(&self, time: i64) -> bool {
        self.periods.iter().rev().find(|p| p.0 <= time).is_some_and(|p| p.1)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct List {
    pub number: u32,
    pub issued: i64,
    /// When there is a newer one at the latest.
    pub next: i64,
    pub services: Vec<Service>,
}

fn bytes<'d, D: serde::Deserializer<'d>>(d: D) -> Result<Vec<u8>, D::Error> {
    B64.decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
}

impl List {
    pub fn of_serbia() -> &'static List {
        static LIST: OnceLock<List> = OnceLock::new();
        LIST.get_or_init(|| serde_json::from_str(include_str!("../trust/rs.json")).expect("checked by a test"))
    }

    /// The service that issued a certificate, or that the certificate itself
    /// belongs to. One that was qualified at that time comes before others.
    pub fn behind(&self, cert: &[u8], time: i64, roles: &[Role]) -> Option<&Service> {
        let (_, x) = X509Certificate::from_der(cert).ok()?;
        let issued = |s: &&Service| {
            X509Certificate::from_der(&s.cert).is_ok_and(|(_, by)| by.subject().as_raw() == x.issuer().as_raw())
                && signed_by(cert, &s.cert)
        };
        let all = || self.services.iter().filter(|s| roles.contains(&s.role));
        let fits = |s: &&Service| s.cert == cert && s.role == Role::Time || issued(s);
        all().filter(|s| s.qualified_at(time)).find(fits).or_else(|| all().find(fits))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    Good,
    Bad,
    /// Signed in a way this program doesn't know.
    Unknown,
}

/// Checks a signature on data with a certificate's key. `algorithm` is as
/// written beside the signature; `hash` is used if it doesn't name one.
pub fn check(cert: &[u8], algorithm: Part, hash: Option<Hash>, data: &[u8], signature: &[u8]) -> Proof {
    let Ok((_, x)) = X509Certificate::from_der(cert) else { return Proof::Unknown };
    let name = algorithm.parts().next().and_then(|p| p.name()).unwrap_or_default();
    let is = |good: bool| if good { Proof::Good } else { Proof::Bad };
    if name == "1.2.840.113549.1.1.10" {
        let Some((hash, mgf, salt)) = pss(algorithm) else { return Proof::Unknown };
        let Ok((n, e)) = crypto::public_parts(cert) else { return Proof::Unknown };
        let block = crypto::rsa_public_raw(&n, &e, signature);
        return is(block.is_ok_and(|b| crypto::pss_check(hash, mgf, &hash.digest(data), salt, &b)));
    }
    let Some(hash) = der::hash(algorithm).or(hash) else { return Proof::Unknown };
    if name.starts_with("1.2.840.113549.1.1.") {
        return match crypto::verify(cert, Algorithm::Pkcs1(hash), &hash.digest(data), signature) {
            Ok(good) => is(good),
            Err(_) => Proof::Unknown,
        };
    }
    if name.starts_with("1.2.840.10045.") {
        let curve = x.public_key().algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok());
        let curve = match curve.map(|c| c.to_id_string()).as_deref() {
            Some("1.2.840.10045.3.1.7") => Curve::P256,
            Some("1.3.132.0.34") => Curve::P384,
            Some("1.3.132.0.35") => Curve::P521,
            _ => return Proof::Unknown,
        };
        let point = &x.public_key().subject_public_key.data;
        let raw = ec::raw_signature(signature, curve.size());
        return is(raw.is_ok_and(|s| curve.verify(point, &hash.digest(data), &s)));
    }
    Proof::Unknown
}

/// The hash, the one for the mask, and the salt's length (RFC 4055, 3.1).
fn pss(algorithm: Part) -> Option<(Hash, Hash, usize)> {
    let (mut hash, mut mask, mut salt) = (Hash::Sha1, Hash::Sha1, 20);
    for p in algorithm.parts().nth(1)?.parts() {
        let inside = p.parts().next()?;
        match p.tag {
            0xA0 => hash = der::hash(inside)?,
            0xA1 => mask = der::hash(inside.parts().nth(1)?)?,
            0xA2 => salt = inside.body.iter().try_fold(0usize, |all, b| Some(all.checked_mul(256)? + *b as usize))?,
            _ => {}
        }
    }
    (salt <= 1024).then_some((hash, mask, salt))
}

/// Whether something in the usual form (what is signed, how, the signature)
/// was signed by the holder of a certificate.
pub fn signed_by(what: &[u8], by: &[u8]) -> bool {
    let run = || {
        let mut parts = der::one(what, SEQUENCE)?.parts();
        let (data, algorithm) = (parts.next()?, parts.tagged(SEQUENCE)?);
        let signature = parts.tagged(BITS)?.bits()?;
        Some(check(by, algorithm, None, data.all, signature))
    };
    run() == Some(Proof::Good)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_the_issuers_of_id_cards() {
        let list = List::of_serbia();
        assert!(list.next > list.issued && list.number >= 38);
        let mup = list.services.iter().filter(|s| {
            let (_, x) = X509Certificate::from_der(&s.cert).unwrap();
            s.role == Role::Issuer && x.subject().to_string().contains("MUP") && s.qualified_at(list.issued)
        });
        assert!(mup.count() >= 4);
        assert!(list.services.iter().all(|s| !s.periods.is_empty() && s.periods.is_sorted()));
    }

    #[test]
    fn periods() {
        let s = Service { role: Role::Issuer, provider: String::new(), periods: vec![(10, true), (20, false)], cert: vec![] };
        assert_eq!([5, 10, 19, 20, 99].map(|t| s.qualified_at(t)), [false, true, true, false, false]);
    }
}

//! Turns certificate files into something people can read.

use crate::card::{CardCert, KeySlot};
use crate::crypto::Hash;
use crate::error::{Error, Result};
use x509_parser::prelude::*;

#[derive(Debug, Clone, PartialEq)]
pub struct CertInfo {
    /// Stable id for other apps: start of the SHA-256 fingerprint.
    pub id: String,
    pub slot: KeySlot,
    pub subject: String,
    pub subject_full: String,
    pub issuer: String,
    pub serial: String,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub fingerprint: String,
    pub key_fid: Option<u16>,
    pub key_bits: u16,
    pub der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub issuer_der: Vec<u8>,
    pub serial_der: Vec<u8>,
}

pub enum Validity {
    NotYet,
    Valid { days_left: i64 },
    Expired,
}

impl CertInfo {
    pub fn read(c: &CardCert) -> Result<Self> {
        let (_, x) = X509Certificate::from_der(&c.der).map_err(|_| Error::BadData("certificate"))?;
        let name = |n: &X509Name| {
            n.iter_common_name()
                .next()
                .or_else(|| n.iter_organization().next())
                .and_then(|a| a.as_str().ok())
                .map(str::to_owned)
                .unwrap_or_else(|| n.to_string())
        };
        let print = Hash::Sha256.digest(&c.der);
        let serial = x.raw_serial();
        Ok(CertInfo {
            id: hex(&print[..8], ""),
            slot: c.slot,
            subject: name(x.subject()),
            subject_full: x.subject().to_string(),
            issuer: name(x.issuer()),
            serial: hex(serial, ":"),
            not_before: x.validity().not_before.timestamp(),
            not_after: x.validity().not_after.timestamp(),
            fingerprint: hex(&print, ":"),
            key_fid: c.key_fid,
            key_bits: c.key_bits,
            subject_der: x.subject().as_raw().to_vec(),
            issuer_der: x.issuer().as_raw().to_vec(),
            serial_der: [&[0x02, serial.len() as u8][..], serial].concat(),
            der: c.der.clone(),
        })
    }

    pub fn purpose(&self) -> &'static str {
        match self.slot {
            KeySlot::Exchange => "Signing in",
            KeySlot::Signature => "Signing documents",
        }
    }

    pub fn validity(&self) -> Validity {
        let now = chrono::Utc::now().timestamp();
        if now < self.not_before {
            Validity::NotYet
        } else if now > self.not_after {
            Validity::Expired
        } else {
            Validity::Valid { days_left: (self.not_after - now) / 86_400 }
        }
    }

    pub fn pem(&self) -> String {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(&self.der);
        let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b.as_bytes().chunks(64) {
            s.push_str(&String::from_utf8_lossy(line));
            s.push('\n');
        }
        s + "-----END CERTIFICATE-----\n"
    }
}

pub fn hex(b: &[u8], sep: &str) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(sep)
}

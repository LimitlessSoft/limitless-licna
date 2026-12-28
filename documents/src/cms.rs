//! The signature itself, in the form PDF programs expect: CMS (RFC 5652) with
//! the attributes PAdES asks for (ETSI EN 319 142-1, level B-B).

use crate::der::{der, BYTES, FIRST, NULL, SEQUENCE, SET};
use bridge_core::crypto::Hash;
use bridge_core::{CertInfo, Result};

const DATA: &[u8] = &[0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, 1];
const SIGNED_DATA: &[u8] = &[0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, 2];
const CONTENT_TYPE: &[u8] = &[0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 3];
const MESSAGE_DIGEST: &[u8] = &[0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 4];
const SIGNING_CERTIFICATE: &[u8] = &[0x06, 11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 16, 2, 47];
const RSA: &[u8] = &[0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1];
const SHA256: &[u8] = &[0x06, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
const VERSION_1: &[u8] = &[2, 1, 1];

/// What the key signs: the document's digest and which certificate it is for.
fn attributes(cert: &CertInfo, digest: &[u8]) -> Vec<u8> {
    let one = |name: &[u8], value: &[u8]| der(SEQUENCE, &[name, &der(SET, &[value])]);
    let print = Hash::Sha256.digest(&cert.der);
    let this_cert = der(SEQUENCE, &[&der(SEQUENCE, &[&der(SEQUENCE, &[&der(BYTES, &[&print])])])]);
    let mut all = [
        one(CONTENT_TYPE, DATA),
        one(MESSAGE_DIGEST, &der(BYTES, &[digest])),
        one(SIGNING_CERTIFICATE, &this_cert),
    ];
    // DER wants the parts of a set in order.
    all.sort();
    all.concat()
}

/// Makes the signature for a document with this SHA-256 digest. `key` signs the
/// SHA-256 digest it gets with the certificate's key (PKCS#1 v1.5).
pub fn sign(cert: &CertInfo, digest: &[u8], key: impl FnOnce(&[u8]) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    let signed = attributes(cert, digest);
    let signature = key(&Hash::Sha256.digest(&der(SET, &[&signed])))?;
    let sha256 = der(SEQUENCE, &[SHA256]);
    let signer = der(
        SEQUENCE,
        &[
            VERSION_1,
            &der(SEQUENCE, &[&cert.issuer_der, &cert.serial_der]),
            &sha256,
            &der(FIRST, &[&signed]),
            &der(SEQUENCE, &[RSA, NULL]),
            &der(BYTES, &[&signature]),
        ],
    );
    let body = der(
        SEQUENCE,
        &[
            VERSION_1,
            &der(SET, &[&sha256]),
            &der(SEQUENCE, &[DATA]),
            &der(FIRST, &[&cert.der]),
            &der(SET, &[&signer]),
        ],
    );
    Ok(der(SEQUENCE, &[SIGNED_DATA, &der(FIRST, &[&body])]))
}

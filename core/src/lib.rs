//! Shared middleware core: talks to ID cards, signs with them, keeps settings.
//! Used by both the desktop app and the PKCS#11 module.

pub mod block;
pub mod card;
pub mod cert;
pub mod crypto;
pub mod ec;
pub mod error;
pub mod practice;
pub mod readers;
pub mod store;
pub mod token;

pub use card::{CardEdge, SignInput, Transport};
pub use cert::CertInfo;
pub use error::{Error, Result};

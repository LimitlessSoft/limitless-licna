//! Signs PDF documents: shows their pages, draws what goes on them, and adds a
//! signature that programs such as Adobe Reader check. Also checks signatures.

pub mod cms;
mod der;
pub mod later;
pub mod look;
pub mod mine;
mod net;
pub mod pdf;
pub mod revoked;
pub mod trust;
pub mod verify;
pub mod view;

pub use look::Look;
pub use pdf::{sign, Stamp};
pub use view::{Document, Page, Picture};

/// Why a document or picture can't be used.
#[derive(Debug, Clone, PartialEq)]
pub enum Problem {
    /// Not a PDF, or too damaged to add to.
    NotPdf,
    /// Needs a password or limits what may be done with it.
    Encrypted,
    /// Whoever signed it first allowed no more changes.
    Locked,
    /// The first signer allowed signatures, but nothing else on the pages.
    OnlySignature,
    NotPicture,
    Card(bridge_core::Error),
}

impl From<bridge_core::Error> for Problem {
    fn from(e: bridge_core::Error) -> Self {
        Problem::Card(e)
    }
}

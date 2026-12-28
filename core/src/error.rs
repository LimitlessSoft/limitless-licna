use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The system's smart card service can't be reached.
    ServiceUnavailable,
    /// The card or reader went away.
    CardRemoved,
    /// Something else has exclusive use of the card.
    CardBusy,
    /// The card doesn't answer like a supported ID card.
    UnsupportedCard,
    /// Wrong PIN; tries left if the card said so.
    WrongPin(Option<u8>),
    PinBlocked,
    /// The PIN isn't 4 to 8 digits.
    PinFormat,
    /// The certificate has no usable private key on the card.
    NoKey,
    /// The card refused a command (status word).
    Refused(u16),
    BadData(&'static str),
    /// A file couldn't be written.
    Save(String),
    /// Something else is wrong with the reader.
    Reader(String),
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::ServiceUnavailable => {
                write!(f, "The computer's smart card service isn't running.")
            }
            Error::CardRemoved => write!(f, "The card was removed. Put it back and try again."),
            Error::CardBusy => write!(f, "Another program is using the card. Try again shortly."),
            Error::UnsupportedCard => write!(f, "This card isn't a supported ID card."),
            Error::WrongPin(Some(0)) => write!(f, "The PIN is now locked after too many wrong tries."),
            Error::WrongPin(Some(1)) => write!(f, "Wrong PIN. 1 try left before the card locks."),
            Error::WrongPin(Some(n)) => write!(f, "Wrong PIN. {n} tries left."),
            Error::WrongPin(None) => write!(f, "Wrong PIN."),
            Error::PinBlocked => write!(f, "The PIN is locked after too many wrong tries."),
            Error::PinFormat => write!(f, "A PIN is 4 to 8 digits."),
            Error::NoKey => write!(f, "This certificate has no private key on the card."),
            Error::Refused(sw) => write!(f, "The card refused the request (code {sw:04X})."),
            Error::BadData(what) => write!(f, "The card returned unreadable data ({what})."),
            Error::Save(s) => write!(f, "Couldn't save: {s}"),
            Error::Reader(s) => write!(f, "Card reader problem: {s}"),
            Error::Other(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<pcsc::Error> for Error {
    fn from(e: pcsc::Error) -> Self {
        use pcsc::Error as P;
        match e {
            P::NoService | P::ServiceStopped => Error::ServiceUnavailable,
            P::NoSmartcard | P::RemovedCard | P::ReaderUnavailable | P::UnknownReader
            | P::ResetCard => Error::CardRemoved,
            P::SharingViolation => Error::CardBusy,
            P::UnresponsiveCard | P::UnpoweredCard | P::UnsupportedCard | P::ProtoMismatch => {
                Error::UnsupportedCard
            }
            other => Error::Reader(other.to_string()),
        }
    }
}

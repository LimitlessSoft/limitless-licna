//! Finds card readers and opens the cards in them.

use crate::card::{CardEdge, Transport};
use crate::cert::CertInfo;
use crate::crypto::{self, Algorithm};
use crate::error::{Error, Result};
use crate::practice::{self, VirtualCard};
use crate::{store, SignInput};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq)]
pub struct Reader {
    pub name: String,
    pub card: CardState,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CardState {
    Empty,
    Ready(CardView),
    Problem(Error),
}

#[derive(Debug, Clone, PartialEq)]
pub struct CardView {
    pub certs: Vec<CertInfo>,
    pub tries_left: Option<u8>,
}

/// The card service can hand the same practice file to two threads at once.
static PRACTICE: Mutex<()> = Mutex::new(());

struct Link<'a> {
    tx: &'a pcsc::Transaction<'a>,
    t0: bool,
}

impl Transport for Link<'_> {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        let mut buf = [0u8; pcsc::MAX_BUFFER_SIZE];
        Ok(self.tx.transmit(apdu, &mut buf)?.to_vec())
    }
    fn is_t0(&self) -> bool {
        self.t0
    }
}

/// Tests and pictures set this, so they can never reach a person's real card:
/// "1" shows only the practice card, anything else no card at all. Without it
/// there is no practice card.
pub const PRACTICE_ONLY: &str = "CARD_BRIDGE_PRACTICE_ONLY";

fn real_cards() -> bool {
    std::env::var_os(PRACTICE_ONLY).is_none()
}

fn practice_card() -> bool {
    std::env::var_os(PRACTICE_ONLY).is_some_and(|v| v == "1")
}

/// Runs `work` with sole use of the card in a reader.
pub fn with_card<R>(reader: &str, work: impl FnOnce(&mut CardEdge) -> Result<R>) -> Result<R> {
    if practice_card() && reader == practice::READER {
        let _one = PRACTICE.lock().unwrap_or_else(|e| e.into_inner());
        let mut v = VirtualCard::new(store::load_practice()?);
        let out = CardEdge::open(&mut v).and_then(|mut c| work(&mut c));
        if v.changed {
            store::save_practice(&v.state)?;
        }
        return out;
    }
    if !real_cards() {
        return Err(Error::CardRemoved);
    }
    let ctx = pcsc::Context::establish(pcsc::Scope::User)?;
    let name = CString::new(reader).map_err(|_| Error::CardRemoved)?;
    let mut work = Some(work);
    let mut tries = 0;
    loop {
        // Another program that is done with its PIN resets the card. That isn't a
        // card being taken out: connect again, as long as nothing was sent yet.
        tries += 1;
        let was_reset = |e: &pcsc::Error| *e == pcsc::Error::ResetCard && tries < 50;
        let mut card = match ctx.connect(&name, pcsc::ShareMode::Shared, pcsc::Protocols::ANY) {
            Err(e) if was_reset(&e) => continue,
            r => r?,
        };
        let mut pin_used = false;
        let out = {
            let tx = match card.transaction() {
                Err(e) if was_reset(&e) => continue,
                r => r?,
            };
            let t0 = match tx.status2_owned() {
                Err(e) if was_reset(&e) => continue,
                r => r?.protocol2() == Some(pcsc::Protocol::T0),
            };
            let Some(work) = work.take() else { return Err(Error::CardBusy) };
            let mut link = Link { tx: &tx, t0 };
            CardEdge::open(&mut link).and_then(|mut c| {
                let r = work(&mut c);
                pin_used = c.pin_was_used();
                r
            })
        };
        // Resetting makes the card forget the PIN, so no other program can ride on it.
        let after = if pin_used { pcsc::Disposition::ResetCard } else { pcsc::Disposition::LeaveCard };
        let _ = card.disconnect(after);
        return out;
    }
}

/// A reader and, if a card is in it, a mark that changes when the card does.
pub struct Presence {
    pub name: String,
    pub card: Option<(u32, Vec<u8>)>,
}

/// Looks at the readers without touching the cards.
pub fn presence() -> Vec<Presence> {
    let real = || -> Result<Vec<Presence>> {
        if !real_cards() {
            return Ok(vec![]);
        }
        let ctx = pcsc::Context::establish(pcsc::Scope::User)?;
        let mut states: Vec<_> = ctx
            .list_readers_owned()?
            .into_iter()
            .map(|n| pcsc::ReaderState::new(n, pcsc::State::UNAWARE))
            .collect();
        if states.is_empty() {
            return Ok(vec![]);
        }
        ctx.get_status_change(std::time::Duration::ZERO, &mut states)?;
        Ok(states
            .iter()
            .map(|s| Presence {
                name: text(s.name()),
                card: s
                    .event_state()
                    .contains(pcsc::State::PRESENT)
                    .then(|| (s.event_count(), s.atr().to_vec())),
            })
            .collect())
    };
    let mut all = real().unwrap_or_default();
    if practice_card() {
        all.push(Presence { name: practice::READER.into(), card: Some((0, vec![])) });
    }
    all
}

/// Gives the practice card its starting PIN and all its tries back.
pub fn reset_practice() -> Result<()> {
    let _one = PRACTICE.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = store::load_practice()?;
    s.reset_pin();
    store::save_practice(&s)
}

fn view(reader: &str) -> CardState {
    let r = with_card(reader, |c| {
        let certs = c.certificates()?.iter().filter_map(|x| CertInfo::read(x).ok()).collect();
        Ok(CardView { certs, tries_left: c.pin_tries_left()? })
    });
    match r {
        Ok(v) => CardState::Ready(v),
        Err(Error::CardRemoved) => CardState::Empty,
        Err(e) => CardState::Problem(e),
    }
}

/// Lists readers, re-reading a card only when it was swapped or `forget` was called.
#[derive(Default)]
pub struct Scanner {
    seen: HashMap<String, (u32, Vec<u8>, CardState)>,
}

pub struct Scan {
    pub readers: Vec<Reader>,
    /// Set when real readers can't be reached at all.
    pub problem: Option<Error>,
}

impl Scanner {
    pub fn forget(&mut self) {
        self.seen.clear();
    }

    pub fn scan(&mut self) -> Scan {
        let mut readers = Vec::new();
        let problem = self.scan_real(&mut readers).err();
        if practice_card() {
            let card = match self.seen.get(practice::READER) {
                Some((_, _, c)) => c.clone(),
                None => {
                    let c = view(practice::READER);
                    self.seen.insert(practice::READER.into(), (0, vec![], c.clone()));
                    c
                }
            };
            readers.push(Reader { name: practice::READER.into(), card });
        }
        self.seen.retain(|k, _| readers.iter().any(|r| r.name == *k));
        Scan { readers, problem }
    }

    fn scan_real(&mut self, out: &mut Vec<Reader>) -> Result<()> {
        if !real_cards() {
            return Ok(());
        }
        let ctx = pcsc::Context::establish(pcsc::Scope::User)?;
        let names = ctx.list_readers_owned()?;
        if names.is_empty() {
            return Ok(());
        }
        let mut states: Vec<_> = names
            .iter()
            .map(|n| pcsc::ReaderState::new(n.clone(), pcsc::State::UNAWARE))
            .collect();
        ctx.get_status_change(std::time::Duration::ZERO, &mut states)?;
        for s in &states {
            let name = text(s.name());
            let card = if s.event_state().contains(pcsc::State::PRESENT) {
                let key = (s.event_count(), s.atr().to_vec());
                match self.seen.get(&name) {
                    // A busy card is worth another look; anything else stays as it was.
                    Some((n, atr, c))
                        if (*n, atr) == (key.0, &key.1)
                            && !matches!(c, CardState::Problem(Error::CardBusy)) =>
                    {
                        c.clone()
                    }
                    _ => {
                        let c = view(&name);
                        self.seen.insert(name.clone(), (key.0, key.1, c.clone()));
                        c
                    }
                }
            } else {
                CardState::Empty
            };
            out.push(Reader { name, card });
        }
        Ok(())
    }
}

fn text(c: &CStr) -> String {
    c.to_string_lossy().into_owned()
}

/// Checks the PIN and signs one block with the key that belongs to `cert`.
pub fn sign_block(reader: &str, cert_der: &[u8], pin: &str, input: SignInput) -> Result<Vec<u8>> {
    with_card(reader, |c| {
        // The card may have been swapped since the certificate was shown.
        let key = c
            .certificates()?
            .iter()
            .find(|x| x.der == cert_der)
            .ok_or(Error::CardRemoved)?
            .key_fid
            .ok_or(Error::NoKey)?;
        c.verify_pin(pin)?;
        c.sign(key, input)
    })
}

/// Signs a digest and checks the result before handing it over.
pub fn sign_digest(reader: &str, cert_der: &[u8], pin: &str, alg: Algorithm, digest: &[u8]) -> Result<Vec<u8>> {
    if digest.len() != alg.hash().len() {
        return Err(Error::BadData("digest length"));
    }
    let sig = match alg {
        Algorithm::Pkcs1(h) => {
            sign_block(reader, cert_der, pin, SignInput::Pkcs1(&crypto::digest_info(h, digest)))?
        }
        Algorithm::Pss(h) => {
            let size = crypto::public_parts(cert_der)?.0.len();
            let block = crypto::pss_encode(h, h, digest, &crypto::random(h.len())?, size)?;
            sign_block(reader, cert_der, pin, SignInput::Raw(&block))?
        }
    };
    if !crypto::verify(cert_der, alg, digest, &sig)? {
        return Err(Error::BadData("signature doesn't match the certificate"));
    }
    Ok(sig)
}

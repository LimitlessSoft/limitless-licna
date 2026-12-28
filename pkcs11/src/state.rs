//! Readers, cards, logins and sessions.

use crate::objects::{self, Home, Object};
use crate::ops::{CipherOp, SignOp};
use bridge_core::crypto::DynDigest;
use bridge_core::readers;
use bridge_core::token::{Abilities, CardName};
use bridge_core::{CardEdge, Error};
use cryptoki_sys::*;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub type Rv<T = ()> = Result<T, CK_RV>;

/// Marks handles of objects that live on the card.
const ON_CARD: CK_OBJECT_HANDLE = 0x8000_0000;

#[derive(Default)]
pub struct State {
    /// A reader's place in this list is its slot number for good.
    pub slots: Vec<Slot>,
    sessions: HashMap<CK_SESSION_HANDLE, Session>,
    counter: u16,
    looked: Option<Instant>,
}

pub struct Slot {
    pub reader: String,
    /// Changes when the card is swapped.
    mark: Option<(u32, Vec<u8>)>,
    card: Card,
}

enum Card {
    /// Nothing known yet, or no card.
    Unread,
    Unusable(CK_RV),
    Ready(Token),
}

pub struct Token {
    pub name: CardName,
    pub abilities: Abilities,
    /// Tries left for the PIN and the admin key, when the card tells.
    pub tries: (Option<u8>, Option<u8>),
    pub login: Login,
    pub objects: BTreeMap<CK_OBJECT_HANDLE, Object>,
    next: CK_OBJECT_HANDLE,
}

/// Kept only while a program is logged in, and wiped after.
pub enum Login {
    Nobody,
    User(Zeroizing<Vec<u8>>),
    Admin(Zeroizing<Vec<u8>>),
}

pub struct Session {
    pub slot: CK_SLOT_ID,
    pub writes: bool,
    pub flags: CK_FLAGS,
    pub found: Option<Vec<CK_OBJECT_HANDLE>>,
    pub digest: Option<Box<dyn DynDigest + Send>>,
    pub sign: Option<SignOp>,
    pub verify: Option<SignOp>,
    pub encrypt: Option<CipherOp>,
    pub decrypt: Option<CipherOp>,
}

pub fn rv(e: Error) -> CK_RV {
    match e {
        Error::CardRemoved => CKR_DEVICE_REMOVED,
        Error::UnsupportedCard => CKR_TOKEN_NOT_RECOGNIZED,
        Error::WrongPin(_) => CKR_PIN_INCORRECT,
        Error::PinBlocked => CKR_PIN_LOCKED,
        Error::PinFormat => CKR_PIN_LEN_RANGE,
        Error::NoKey => CKR_KEY_HANDLE_INVALID,
        Error::Refused(sw) => match sw {
            0x63C0..=0x63CF => CKR_PIN_INCORRECT,
            0x6982 => CKR_USER_NOT_LOGGED_IN,
            0x6983 => CKR_PIN_LOCKED,
            0x6A81 => CKR_MECHANISM_INVALID,
            0x6A84 => CKR_DEVICE_MEMORY,
            _ => CKR_DEVICE_ERROR,
        },
        Error::ServiceUnavailable | Error::CardBusy | Error::BadData(_) | Error::Save(_) | Error::Reader(_) | Error::Other(_) => CKR_DEVICE_ERROR,
    }
}

impl Token {
    fn read(c: &mut CardEdge) -> Result<Self, Error> {
        let mut t = Token {
            name: CardName::default(),
            abilities: Abilities::default(),
            tries: (None, None),
            login: Login::Nobody,
            objects: BTreeMap::new(),
            next: 0,
        };
        t.refresh(c)?;
        for o in objects::read_all(c)? {
            t.add(o);
        }
        Ok(t)
    }

    /// The parts of the card's description that change as it is used.
    pub fn refresh(&mut self, c: &mut CardEdge) -> Result<(), Error> {
        let optional = |e: Error| if matches!(e, Error::Refused(_) | Error::BadData(_)) { Ok(()) } else { Err(e) };
        match c.abilities() {
            Ok(a) => self.abilities = a,
            Err(e) => {
                optional(e)?;
                // Older cards may not describe themselves; these are the usual values.
                self.abilities = Abilities { max_pin: 8, user_pin_set: true, rsa: vec![2048], ..Default::default() };
            }
        }
        match c.card_name() {
            Ok(n) => self.name = n,
            Err(e) => {
                optional(e)?;
                self.name = CardName { label: b"ID card".to_vec(), serial: vec![] };
            }
        }
        self.tries = (c.tries_left(1)?, c.tries_left(2)?);
        Ok(())
    }

    pub fn add(&mut self, o: Object) -> CK_OBJECT_HANDLE {
        self.next += 1;
        let h = self.next | if o.home_is_card() { ON_CARD } else { 0 };
        self.objects.insert(h, o);
        h
    }

    pub fn is_user(&self) -> bool {
        matches!(self.login, Login::User(_))
    }

    pub fn object(&self, h: CK_OBJECT_HANDLE) -> Rv<&Object> {
        let o = self.objects.get(&h).ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        if o.flag(CKA_PRIVATE) && !self.is_user() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        Ok(o)
    }

    fn log_out(&mut self) {
        self.login = Login::Nobody;
        // What only the user may see goes with the login.
        self.objects.retain(|_, o| !(o.flag(CKA_PRIVATE) && matches!(o.home, Home::Data(_) | Home::Session(_))));
    }
}

impl State {
    /// Notices readers and cards that came or went.
    pub fn look(&mut self, now: bool) {
        if !now && self.looked.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return;
        }
        let seen = readers::presence();
        for p in &seen {
            if !self.slots.iter().any(|s| s.reader == p.name) {
                self.slots.push(Slot { reader: p.name.clone(), mark: None, card: Card::Unread });
            }
        }
        for i in 0..self.slots.len() {
            let mark = seen.iter().find(|p| p.name == self.slots[i].reader).and_then(|p| p.card.clone());
            if mark != self.slots[i].mark {
                self.forget_card(i as CK_SLOT_ID);
                self.slots[i].mark = mark;
            }
        }
        self.looked = Some(Instant::now());
    }

    /// Another card, or none: nothing known about the old one holds any more.
    fn forget_card(&mut self, slot: CK_SLOT_ID) {
        self.sessions.retain(|_, s| s.slot != slot);
        if let Some(s) = self.slots.get_mut(slot as usize) {
            s.mark = None;
            s.card = Card::Unread;
        }
    }

    /// Reads the card again next time, after its content was replaced.
    pub fn reread(&mut self, slot: CK_SLOT_ID) {
        if let Some(s) = self.slots.get_mut(slot as usize) {
            s.card = Card::Unread;
        }
    }

    pub fn slot(&self, slot: CK_SLOT_ID) -> Rv<&Slot> {
        self.slots.get(slot as usize).ok_or(CKR_SLOT_ID_INVALID)
    }

    pub fn has_card(&self, slot: CK_SLOT_ID) -> bool {
        self.slot(slot).is_ok_and(|s| s.mark.is_some())
    }

    pub fn token(&mut self, slot: CK_SLOT_ID) -> Rv<&mut Token> {
        let s = self.slot(slot)?;
        if s.mark.is_none() {
            return Err(CKR_TOKEN_NOT_PRESENT);
        }
        if matches!(s.card, Card::Unread) {
            let read = readers::with_card(&s.reader, Token::read);
            let card = match read {
                Ok(t) => Card::Ready(t),
                Err(Error::UnsupportedCard) => Card::Unusable(CKR_TOKEN_NOT_RECOGNIZED),
                Err(Error::CardRemoved) => {
                    self.forget_card(slot);
                    return Err(CKR_TOKEN_NOT_PRESENT);
                }
                // Busy or a hiccup: worth another try next time.
                Err(e) => return Err(rv(e)),
            };
            self.slots[slot as usize].card = card;
        }
        match &mut self.slots[slot as usize].card {
            Card::Ready(t) => Ok(t),
            Card::Unusable(e) => Err(*e),
            Card::Unread => Err(CKR_DEVICE_ERROR),
        }
    }

    /// Runs `work` on the card, proving again who is logged in.
    pub fn on_card<R>(&mut self, slot: CK_SLOT_ID, work: impl FnOnce(&mut CardEdge) -> Result<R, Error>) -> Rv<R> {
        let reader = self.slot(slot)?.reader.clone();
        let t = self.token(slot)?;
        let mut refused = false;
        let r = readers::with_card(&reader, |c| {
            let proof = match &t.login {
                Login::Nobody => Ok(()),
                Login::User(pin) => c.verify_role(1, pin),
                Login::Admin(key) => c.admin_login(key),
            };
            refused = matches!(proof, Err(Error::WrongPin(_) | Error::PinBlocked));
            proof?;
            work(c)
        });
        if refused {
            // The remembered PIN no longer fits; trying it again would lock the card.
            t.log_out();
        }
        if matches!(r, Err(Error::CardRemoved)) {
            self.forget_card(slot);
        }
        r.map_err(rv)
    }

    // ---- sessions ----

    pub fn session(&mut self, h: CK_SESSION_HANDLE) -> Rv<&mut Session> {
        self.look(false);
        self.sessions.get_mut(&h).ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    /// The session's slot, whether it may write, and its card.
    pub fn place(&mut self, h: CK_SESSION_HANDLE) -> Rv<(CK_SLOT_ID, bool, &mut Token)> {
        let s = self.session(h)?;
        let (slot, writes) = (s.slot, s.writes);
        Ok((slot, writes, self.token(slot)?))
    }

    pub fn count(&self, slot: CK_SLOT_ID, only_writing: bool) -> usize {
        self.sessions.values().filter(|s| s.slot == slot && (s.writes || !only_writing)).count()
    }

    pub fn open(&mut self, slot: CK_SLOT_ID, flags: CK_FLAGS) -> Rv<CK_SESSION_HANDLE> {
        if flags & CKF_SERIAL_SESSION == 0 {
            return Err(CKR_SESSION_PARALLEL_NOT_SUPPORTED);
        }
        self.look(true);
        if self.has_card(slot) && self.count(slot, false) == 0 {
            // Another program may have changed the card while nobody here used it.
            self.reread(slot);
        }
        let writes = flags & CKF_RW_SESSION != 0;
        if !writes && matches!(self.token(slot)?.login, Login::Admin(_)) {
            return Err(CKR_SESSION_READ_WRITE_SO_EXISTS);
        }
        self.token(slot)?;
        // Slot, a mark for read-only sessions, and a running number.
        let h = loop {
            self.counter = self.counter % 0x7FFF + 1;
            let h = slot << 16 | if writes { 0 } else { 0x8000 } | self.counter as CK_SESSION_HANDLE;
            if !self.sessions.contains_key(&h) {
                break h;
            }
            if self.sessions.len() >= 0x7FFF {
                return Err(CKR_SESSION_COUNT);
            }
        };
        self.sessions.insert(
            h,
            Session { slot, writes, flags, found: None, digest: None, sign: None, verify: None, encrypt: None, decrypt: None },
        );
        Ok(h)
    }

    pub fn close(&mut self, h: CK_SESSION_HANDLE) -> Rv {
        let slot = self.session(h)?.slot;
        self.sessions.remove(&h);
        let last = self.count(slot, false) == 0;
        if let Card::Ready(t) = &mut self.slots[slot as usize].card {
            t.objects.retain(|_, o| o.home != Home::Session(h));
            if last {
                t.log_out();
            }
        }
        Ok(())
    }

    pub fn close_all(&mut self, slot: CK_SLOT_ID) -> Rv {
        self.slot(slot)?;
        self.look(true);
        if !self.has_card(slot) {
            return Err(CKR_DEVICE_REMOVED);
        }
        let all: Vec<_> = self.sessions.iter().filter(|(_, s)| s.slot == slot).map(|(h, _)| *h).collect();
        for h in all {
            self.close(h)?;
        }
        Ok(())
    }

    pub fn session_state(&mut self, h: CK_SESSION_HANDLE) -> Rv<CK_STATE> {
        let (_, writes, t) = self.place(h)?;
        Ok(match (&t.login, writes) {
            (Login::Admin(_), _) => CKS_RW_SO_FUNCTIONS,
            (Login::User(_), true) => CKS_RW_USER_FUNCTIONS,
            (Login::User(_), false) => CKS_RO_USER_FUNCTIONS,
            (Login::Nobody, true) => CKS_RW_PUBLIC_SESSION,
            (Login::Nobody, false) => CKS_RO_PUBLIC_SESSION,
        })
    }

    // ---- PINs ----

    pub fn log_in(&mut self, h: CK_SESSION_HANDLE, who: CK_USER_TYPE, pin: &[u8]) -> Rv {
        let slot = self.session(h)?.slot;
        let only_reading = self.count(slot, true) < self.count(slot, false);
        let t = self.token(slot)?;
        match (who, &t.login) {
            (CKU_CONTEXT_SPECIFIC, Login::Nobody) => return Err(CKR_OPERATION_NOT_INITIALIZED),
            (CKU_USER, Login::User(_)) | (CKU_SO, Login::Admin(_)) => return Err(CKR_USER_ALREADY_LOGGED_IN),
            (CKU_USER | CKU_SO, Login::User(_) | Login::Admin(_)) => return Err(CKR_USER_ANOTHER_ALREADY_LOGGED_IN),
            (CKU_USER | CKU_SO | CKU_CONTEXT_SPECIFIC, _) => {}
            _ => return Err(CKR_USER_TYPE_INVALID),
        }
        if who == CKU_SO {
            if only_reading {
                return Err(CKR_SESSION_READ_ONLY_EXISTS);
            }
            let key = admin_key(pin).ok_or(CKR_PIN_INCORRECT)?;
            self.on_card(slot, |c| c.admin_login(&key))?;
            self.token(slot)?.login = Login::Admin(key);
            return Ok(());
        }
        if !t.abilities.user_pin_set {
            return Err(CKR_USER_PIN_NOT_INITIALIZED);
        }
        if pin.len() > t.abilities.max_pin as usize {
            return Err(CKR_PIN_INCORRECT);
        }
        let pin = Zeroizing::new(pin.to_vec());
        if who == CKU_CONTEXT_SPECIFIC {
            // Already logged in; the program only wants the PIN checked again.
            let reader = self.slot(slot)?.reader.clone();
            return readers::with_card(&reader, |c| c.verify_role(1, &pin)).map_err(rv);
        }
        let hidden = self.on_card(slot, |c| {
            c.verify_role(1, &pin)?;
            objects::read_data(c, true)
        })?;
        let t = self.token(slot)?;
        t.login = Login::User(pin);
        for o in hidden {
            t.add(o);
        }
        Ok(())
    }

    pub fn log_out(&mut self, h: CK_SESSION_HANDLE) -> Rv {
        let (_, _, t) = self.place(h)?;
        if matches!(t.login, Login::Nobody) {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        t.log_out();
        Ok(())
    }

    pub fn init_pin(&mut self, h: CK_SESSION_HANDLE, pin: &[u8]) -> Rv {
        let (slot, _, t) = self.place(h)?;
        if !matches!(t.login, Login::Admin(_)) {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        check_new_pin(pin, t)?;
        self.on_card(slot, |c| c.set_role_pin(1, pin))?;
        self.token(slot)?.abilities.user_pin_set = true;
        Ok(())
    }

    pub fn set_pin(&mut self, h: CK_SESSION_HANDLE, old: &[u8], new: &[u8]) -> Rv {
        let (slot, writes, t) = self.place(h)?;
        if !writes {
            return Err(CKR_SESSION_READ_ONLY);
        }
        let reader = |s: &Self| Ok::<_, CK_RV>(s.slot(slot)?.reader.clone());
        if matches!(t.login, Login::Admin(_)) {
            let (old, new) = (admin_key(old).ok_or(CKR_PIN_LEN_RANGE)?, admin_key(new).ok_or(CKR_PIN_LEN_RANGE)?);
            readers::with_card(&reader(self)?, |c| {
                c.admin_login(&old)?;
                c.set_admin_key(&new)
            })
            .map_err(rv)?;
            self.token(slot)?.login = Login::Admin(new);
            return Ok(());
        }
        if old.len() > t.abilities.max_pin as usize {
            return Err(CKR_PIN_INCORRECT);
        }
        check_new_pin(new, t)?;
        // Not through `on_card`: a wrong old PIN must cost one try, not two.
        let r = readers::with_card(&reader(self)?, |c| c.change_role_pin(1, old, new));
        let t = self.token(slot)?;
        if t.is_user() {
            match &r {
                Ok(()) => t.login = Login::User(Zeroizing::new(new.to_vec())),
                Err(Error::PinBlocked | Error::WrongPin(Some(0))) => t.log_out(),
                Err(_) => {}
            }
        }
        r.map_err(rv)
    }

    /// Wipes the card and gives it a name. The PIN becomes 0000.
    pub fn prepare(&mut self, slot: CK_SLOT_ID, pin: &[u8], label: &[u8; 32]) -> Rv {
        self.slot(slot)?;
        self.look(true);
        self.token(slot)?;
        if self.count(slot, false) > 0 {
            return Err(CKR_SESSION_EXISTS);
        }
        let key = admin_key(pin).ok_or(CKR_PIN_INCORRECT)?;
        let r = self.on_card(slot, |c| {
            c.prepare(&key)?;
            c.set_label(&key, label)
        });
        self.reread(slot);
        r
    }
}

fn check_new_pin(pin: &[u8], t: &Token) -> Rv {
    if (4..=t.abilities.max_pin as usize).contains(&pin.len()) { Ok(()) } else { Err(CKR_PIN_LEN_RANGE) }
}

/// The admin key is typed as 48 hex digits (or 64 on cards with AES keys).
fn admin_key(pin: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !matches!(pin.len(), 48 | 64) {
        return None;
    }
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let key: Option<Vec<u8>> = pin.chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect();
    key.map(Zeroizing::new)
}

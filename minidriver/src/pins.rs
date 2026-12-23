//! PINs and the admin key. Windows numbers them 1 (the user) to 7; 2 is the admin.

use crate::abi::*;
use crate::*;
use bridge_core::CardEdge;

const USER: u8 = 1;
const ADMIN: u8 = 2;

/// How a PIN is given, as the card's setup file says.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Typed,
    /// Typed on the reader or in the driver's own window.
    Outside,
    /// A key that answers the card's question.
    Challenge,
    Empty,
    Other,
}

/// The 13 bytes of setup for one PIN; the first says what kind it is.
pub(crate) fn setup_of(setup: &[u8], pin: u8) -> Rv<&[u8]> {
    let at = 9 + 13 * (pin as usize - 1);
    setup.get(at..at + 13).ok_or(UNEXPECTED)
}

fn kind(c: &mut CardEdge, pin: u8) -> Rv<Kind> {
    let setup = c.pin_setup()?;
    Ok(match setup_of(&setup, pin)?[0] {
        0 => Kind::Typed,
        1 => Kind::Outside,
        2 => Kind::Challenge,
        3 => Kind::Empty,
        _ => Kind::Other,
    })
}

pub(crate) fn pin_number(id: D) -> Rv<u8> {
    if (1..=7).contains(&id) { Ok(id as u8) } else { Err(BAD_PARAMETER) }
}

unsafe fn who(name: Wide) -> Rv<u8> {
    match wide(name)?.as_str() {
        "user" => Ok(USER),
        "admin" => Ok(ADMIN),
        _ => Err(BAD_PARAMETER),
    }
}

/// The admin key's questions are 8 bytes long, 16 on the newest cards.
fn question_len(c: &mut CardEdge) -> Rv<u8> {
    Ok(if c.abilities()?.aes_admin { 16 } else { 8 })
}

fn answer(c: &mut CardEdge, pin: u8, response: &[u8]) -> Rv<Result<(), Error>> {
    if response.len() != question_len(c)? as usize {
        return Err(WRONG_PIN);
    }
    Ok(c.answer_as(pin, response))
}

/// Passes a wrong PIN on, and tells the caller how many tries are left.
unsafe fn tell(r: Result<(), Error>, tries: *mut D) -> Rv {
    match &r {
        Err(Error::WrongPin(Some(n))) => put(tries, *n as D),
        Err(Error::PinBlocked) => put(tries, 0),
        _ => {}
    }
    Ok(r?)
}

fn log_out(c: &mut CardEdge, pins: D) -> Rv {
    // Windows' bit for PIN 1 is the second; the card's is the first.
    Ok(c.log_out((pins >> 1 & 0x7F) as u8)?)
}

unsafe fn question(call: &Call, pin: Option<u8>, out: *mut Bytes, out_len: *mut D) -> Rv {
    if out.is_null() || out_len.is_null() {
        return Err(BAD_PARAMETER);
    }
    let q = call.card(|c| {
        if let Some(pin) = pin {
            if kind(c, pin)? != Kind::Challenge {
                return Err(BAD_PARAMETER);
            }
        }
        let len = question_len(c)?;
        Ok(c.challenge(len)?)
    })?;
    put(out_len, q.len() as D);
    put(out, call.give(&q)?);
    Ok(())
}

const SESSION_PINS: D = 0x3000_0000;
const NO_WINDOWS: D = 0x40;
const UNLOCK: D = 1;
const CHANGE: D = 2;

windows! {
    authenticate_pin(call, user: Wide, pin: Bytes, len: D, tries: *mut D) {
        if len == 0 || len == D::MAX {
            return Err(BAD_PARAMETER);
        }
        let pin = bytes(pin, len)?;
        if pin.last() == Some(&0) {
            return Err(WRONG_PIN);
        }
        let who = who(user)?;
        let r = call.card(|c| Ok(c.verify_role(who, pin)))?;
        tell(r, tries)
    }

    get_challenge(call, out: *mut Bytes, out_len: *mut D) {
        question(&call, None, out, out_len)
    }

    authenticate_challenge(call, response: Bytes, len: D, tries: *mut D) {
        let response = bytes(response, len)?;
        if response.is_empty() {
            return Err(BAD_PARAMETER);
        }
        let r = call.card(|c| answer(c, ADMIN, response))?;
        tell(r, tries)
    }

    unblock_pin(call, user: Wide, response: Bytes, response_len: D, pin: Bytes, pin_len: D, retries: D, flags: D) {
        let (response, pin) = (bytes(response, response_len)?, bytes(pin, pin_len)?);
        // The only way in is the admin's answer; the number of tries is fixed.
        if response.is_empty() || pin.is_empty() || flags != 1 || retries != 0 {
            return Err(BAD_PARAMETER);
        }
        let who = who(user)?;
        call.card(|c| {
            if pin.len() > c.abilities()?.max_pin as usize {
                return Err(WRONG_PIN);
            }
            answer(c, ADMIN, response)??;
            let r = c.unlock_role_pin(who, pin);
            log_out(c, 1 << ADMIN)?;
            Ok(r?)
        })
    }

    change_authenticator(call, user: Wide, old: Bytes, old_len: D, new: Bytes, new_len: D, retries: D, flags: D, tries: *mut D) {
        let (old, new) = (bytes(old, old_len)?, bytes(new, new_len)?);
        let who = who(user)?;
        if old.is_empty() || new.is_empty() || retries != 0 || (who, flags) != (ADMIN, 1) && (who, flags) != (USER, 2) {
            return Err(BAD_PARAMETER);
        }
        let r = call.card(|c| {
            if who == ADMIN {
                let r = answer(c, ADMIN, old)?;
                return Ok(r.and_then(|()| c.set_role_key(ADMIN, new, false)));
            }
            let r = c.change_role_pin(USER, old, new);
            Ok(r.and_then(|()| c.verify_role(USER, new)))
        })?;
        tell(r, tries)
    }

    deauthenticate(call, user: Wide, flags: D) {
        let who = who(user)?;
        if flags != 0 {
            return Err(BAD_PARAMETER);
        }
        call.card(|c| log_out(c, 1 << who))
    }

    // ---- version 6: the same for any of the seven PINs ----

    get_challenge_ex(call, pin: D, out: *mut Bytes, out_len: *mut D, flags: D) {
        let pin = pin_number(pin)?;
        if flags != 0 {
            return Err(BAD_PARAMETER);
        }
        question(&call, Some(pin), out, out_len)
    }

    authenticate_ex(call, pin: D, flags: D, data: Bytes, len: D, session: *mut Bytes, session_len: *mut D, tries: *mut D) {
        let pin = pin_number(pin)?;
        if flags & !(SESSION_PINS | NO_WINDOWS) != 0 || flags & SESSION_PINS == SESSION_PINS {
            return Err(BAD_PARAMETER);
        }
        if flags & SESSION_PINS != 0 {
            return Err(if session.is_null() || session_len.is_null() { BAD_PARAMETER } else { UNSUPPORTED });
        }
        let data = if data.is_null() || len == D::MAX { &[][..] } else { bytes(data, len)? };
        let r = call.card(|c| match kind(c, pin)? {
            Kind::Typed | Kind::Challenge if data.is_empty() => Err(BAD_PARAMETER),
            Kind::Typed => Ok(c.verify_role(pin, data)),
            Kind::Challenge => answer(c, pin, data),
            Kind::Outside if flags & NO_WINDOWS != 0 => Err(BAD_PARAMETER),
            // The original asks in a window of its own here. This driver has none.
            Kind::Outside | Kind::Empty => Err(UNSUPPORTED),
            Kind::Other => Ok(Ok(())),
        })?;
        tell(r, tries)
    }

    change_authenticator_ex(call, flags: D, by: D, proof: Bytes, proof_len: D, pin: D, new: Bytes, new_len: D, retries: D, tries: *mut D) {
        let (by, pin) = (pin_number(by)?, pin_number(pin)?);
        let (proof, new) = (bytes(proof, proof_len)?, bytes(new, new_len)?);
        let unlocking = flags == UNLOCK;
        if proof.is_empty() || new.is_empty() || retries != 0 || !matches!(flags, UNLOCK | CHANGE) || unlocking && by == pin {
            return Err(BAD_PARAMETER);
        }
        let r = call.card(|c| {
            let a = c.abilities()?;
            if a.pins >> (by - 1) & a.pins >> (pin - 1) & 1 == 0 {
                return Err(BAD_PARAMETER);
            }
            let (how, target) = (kind(c, by)?, kind(c, pin)?);
            if matches!(how, Kind::Outside | Kind::Empty) || target == Kind::Empty {
                return Err(UNSUPPORTED);
            }
            if target != Kind::Challenge && new.len() > a.max_pin as usize {
                return Err(WRONG_PIN);
            }
            let proved = match how {
                Kind::Typed => c.verify_role(by, proof),
                _ => answer(c, by, proof)?,
            };
            if proved.is_err() {
                return Ok(proved);
            }
            let changed = match (target, unlocking) {
                (Kind::Challenge, _) => c.set_role_key(pin, new, unlocking),
                (_, true) => c.unlock_role_pin(pin, new),
                (_, false) => c.set_role_pin(pin, new).and_then(|()| match how {
                    Kind::Typed => c.verify_role(by, if by == pin { new } else { proof }),
                    _ => Ok(()),
                }),
            };
            if unlocking {
                log_out(c, 1 << by)?;
            }
            Ok(changed)
        })?;
        tell(r, tries)
    }

    deauthenticate_ex(call, pins: D, flags: D) {
        if pins == 0 || pins & !0xFF != 0 || flags != 0 {
            return Err(BAD_PARAMETER);
        }
        call.card(|c| log_out(c, pins))
    }
}

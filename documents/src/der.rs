//! Reading and writing the form certificates and signatures are in (DER).

use bridge_core::crypto::Hash;
use chrono::NaiveDateTime;

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const INTEGER: u8 = 0x02;
pub const BITS: u8 = 0x03;
pub const BYTES: u8 = 0x04;
pub const NAME: u8 = 0x06;
/// The tag with number 0 around something else. The next numbers follow it.
pub const FIRST: u8 = 0xA0;
pub const NULL: &[u8] = &[5, 0];

pub fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match body.len() {
        n @ 0..=127 => out.push(n as u8),
        n => {
            let len = n.to_be_bytes();
            let len = &len[len.iter().position(|b| *b != 0).unwrap_or(0)..];
            out.push(0x80 | len.len() as u8);
            out.extend(len);
        }
    }
    out.extend(body);
    out
}

#[derive(Clone, Copy)]
pub struct Part<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    /// With the tag and the length.
    pub all: &'a [u8],
}

impl<'a> Part<'a> {
    pub fn parts(&self) -> Parts<'a> {
        Parts(self.body)
    }

    /// An object's name, as in 1.2.840.113549.
    pub fn name(&self) -> Option<String> {
        if self.tag != NAME {
            return None;
        }
        let mut numbers: Vec<u64> = vec![];
        let mut n = 0u64;
        for b in self.body {
            n = n.checked_mul(128)? + u64::from(b & 0x7F);
            if b & 0x80 == 0 {
                numbers.push(n);
                n = 0;
            }
        }
        let first = *numbers.first()?;
        let (a, b) = if first < 80 { (first / 40, first % 40) } else { (2, first - 80) };
        let rest = numbers[1..].iter().map(|n| format!(".{n}")).collect::<String>();
        Some(format!("{a}.{b}{rest}"))
    }

    /// Unix seconds.
    pub fn time(&self) -> Option<i64> {
        let text = std::str::from_utf8(self.body).ok()?.strip_suffix('Z')?;
        let text = match self.tag {
            // Two digits of the year: up to 49 they are of this century.
            0x17 => format!("{}{text}", if text.get(..2)? < "50" { "20" } else { "19" }),
            0x18 => text.split('.').next()?.to_owned(),
            _ => return None,
        };
        Some(NaiveDateTime::parse_from_str(&text, "%Y%m%d%H%M%S").ok()?.and_utc().timestamp())
    }

    /// What is in a string of bits that are whole bytes.
    pub fn bits(&self) -> Option<&'a [u8]> {
        match self.body {
            [0, rest @ ..] if self.tag == BITS => Some(rest),
            _ => None,
        }
    }
}

/// Parts one after another. Ends early at something unreadable.
#[derive(Clone, Copy)]
pub struct Parts<'a>(pub &'a [u8]);

impl<'a> Iterator for Parts<'a> {
    type Item = Part<'a>;

    fn next(&mut self) -> Option<Part<'a>> {
        let [tag, first, ..] = *self.0 else { return None };
        if tag & 0x1F == 0x1F {
            return None;
        }
        let (len, head) = if first < 0x80 {
            (first as usize, 2)
        } else {
            let n = (first & 0x7F) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            (self.0.get(2..2 + n)?.iter().fold(0, |all, b| all << 8 | *b as usize), 2 + n)
        };
        let end = head.checked_add(len)?;
        let all = self.0.get(..end)?;
        self.0 = &self.0[end..];
        Some(Part { tag, body: &all[head..], all })
    }
}

impl<'a> Parts<'a> {
    /// The next part, if it has this tag.
    pub fn tagged(&mut self, tag: u8) -> Option<Part<'a>> {
        let mut after = *self;
        let part = after.next().filter(|p| p.tag == tag)?;
        *self = after;
        Some(part)
    }
}

pub fn one(data: &[u8], tag: u8) -> Option<Part<'_>> {
    Parts(data).tagged(tag)
}

/// Some programs write parts without saying how long they are, only where they
/// end (BER). This writes such parts again with their lengths. Everything else,
/// also what is signed, stays as it is.
pub fn with_lengths(data: &[u8]) -> Option<Vec<u8>> {
    fn go(data: &[u8], depth: usize) -> Option<(Vec<u8>, usize)> {
        let [tag, first, ..] = *data else { return None };
        if first != 0x80 {
            let all = Parts(data).next()?.all;
            return Some((all.to_vec(), all.len()));
        }
        if tag & 0x20 == 0 || depth == 0 {
            return None;
        }
        let (mut at, mut inside) = (2, vec![]);
        while !data.get(at..)?.starts_with(&[0, 0]) {
            let (part, len) = go(&data[at..], depth - 1)?;
            inside.push(part);
            at += len;
        }
        let out = if tag == BYTES | 0x20 {
            // A string in pieces.
            let pieces: Option<Vec<&[u8]>> = inside.iter().map(|p| Some(one(p, BYTES)?.body)).collect();
            der(BYTES, &pieces?)
        } else {
            der(tag, &[&inside.concat()])
        };
        Some((out, at + 2))
    }
    Some(go(data, 16)?.0)
}

/// The hash an algorithm's name stands for, alone or as part of a signature's.
pub fn hash(algorithm: Part) -> Option<Hash> {
    Some(match algorithm.parts().next()?.name()?.as_str() {
        "1.3.14.3.2.26" | "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" => Hash::Sha1,
        "2.16.840.1.101.3.4.2.4" | "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" => Hash::Sha224,
        "2.16.840.1.101.3.4.2.1" | "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => Hash::Sha256,
        "2.16.840.1.101.3.4.2.2" | "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => Hash::Sha384,
        "2.16.840.1.101.3.4.2.3" | "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => Hash::Sha512,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        assert_eq!(der(4, &[&[7; 3]]), [4, 3, 7, 7, 7]);
        assert_eq!(der(4, &[&[0; 200]])[..3], [4, 0x81, 200]);
        assert_eq!(der(4, &[&[0; 300]])[..4], [4, 0x82, 1, 44]);
        let long = der(4, &[&[1; 300]]);
        assert_eq!(one(&long, 4).unwrap().body, [1; 300]);
        assert!(one(&long[..200], 4).is_none() && one(&[4, 0x84, 255, 255, 255, 255], 4).is_none());
    }

    #[test]
    fn parts_without_lengths() {
        let ber = [0x30, 0x80, 0x24, 0x80, 4, 1, 7, 4, 1, 8, 0, 0, 2, 1, 5, 0, 0, 9, 9];
        assert_eq!(with_lengths(&ber).unwrap(), [0x30, 7, 4, 2, 7, 8, 2, 1, 5]);
        assert_eq!(with_lengths(&[0x30, 0x80, 2, 1, 5]), None);
        assert_eq!(with_lengths(&[0x30, 0x80].repeat(50_000)), None);
    }

    #[test]
    fn names_and_times() {
        let part = |tag, body| Part { tag, body, all: body };
        assert_eq!(part(6, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]).name().unwrap(), "1.2.840.113549");
        assert_eq!(part(0x17, b"261228140000Z").time(), part(0x18, b"20261228140000.5Z").time());
        assert_eq!(part(0x17, b"700101000001Z").time(), Some(1));
        assert_eq!(part(0x17, "é60101000001Z".as_bytes()).time(), None);
    }
}

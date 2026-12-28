//! What the window says about errors and certificates. The core and the web API
//! speak English, for whoever writes programs.

use bridge_core::card::KeySlot;
use bridge_core::{CertInfo, Error};
use bridge_documents::Problem;

pub fn error(e: &Error) -> String {
    match e {
        Error::ServiceUnavailable => "Servis za pametne kartice na računaru nije pokrenut.".into(),
        Error::CardRemoved => "Kartica je izvađena. Vratite je i pokušajte ponovo.".into(),
        Error::CardBusy => "Drugi program koristi karticu. Pokušajte ponovo za koji trenutak.".into(),
        Error::UnsupportedCard => "Ovo nije podržana lična karta.".into(),
        Error::WrongPin(Some(0)) => "PIN je sada zaključan zbog previše pogrešnih pokušaja.".into(),
        Error::WrongPin(Some(n)) => format!("Pogrešan PIN. Preostalo pokušaja: {n}."),
        Error::WrongPin(None) => "Pogrešan PIN.".into(),
        Error::PinBlocked => "PIN je zaključan zbog previše pogrešnih pokušaja.".into(),
        Error::PinFormat => "PIN ima od 4 do 8 cifara.".into(),
        Error::NoKey => "Na kartici nema privatnog ključa za ovaj sertifikat.".into(),
        Error::Refused(code) => format!("Kartica je odbila zahtev (kod {code:04X})."),
        Error::BadData(what) => format!("Kartica je vratila nečitljive podatke ({what})."),
        Error::Save(why) => format!("Čuvanje nije uspelo: {why}"),
        Error::Reader(why) => format!("Problem sa čitačem kartica: {why}"),
        Error::Other(why) => format!("Nešto nije uspelo: {why}"),
    }
}

pub fn problem(p: &Problem) -> String {
    match p {
        Problem::NotPdf => "Ovaj fajl nije ispravan PDF. Ako se inače otvara, sačuvajte ga ponovo kao PDF.".into(),
        Problem::Encrypted => "Dokument je zaštićen lozinkom ili ograničenjima, pa ne može da se potpiše.".into(),
        Problem::Locked => "Prvi potpisnik je zaključao dokument, pa ne može više da se potpiše.".into(),
        Problem::OnlySignature => {
            "Prvi potpisnik je dozvolio samo potpise. Ostavite na dokumentu samo jedan element.".into()
        }
        Problem::NotPicture => "Ova slika ne može da se otvori. Izaberite PNG ili JPEG.".into(),
        Problem::Card(e) => error(e),
    }
}

/// What a certificate is for.
pub fn purpose(c: &CertInfo) -> &'static str {
    match c.slot {
        KeySlot::Exchange => "Prijavljivanje",
        KeySlot::Signature => "Potpisivanje dokumenata",
    }
}

/// The name of the person, without the numbers cards put beside it.
pub fn person(c: &CertInfo) -> String {
    let words = c.subject.split_whitespace().filter(|w| !w.chars().any(|c| c.is_ascii_digit()));
    // Cards write names in capitals.
    let tidy = |w: &str| -> String {
        let mut start = true;
        w.chars()
            .flat_map(|c| {
                let out: Vec<char> = if start { c.to_uppercase().collect() } else { c.to_lowercase().collect() };
                start = !c.is_alphabetic();
                out
            })
            .collect()
    };
    words.map(tidy).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_without_numbers() {
        let named = |s: &str| {
            let mut c = CertInfo::read(&bridge_core::card::CardCert {
                slot: KeySlot::Signature,
                der: sample(),
                key_fid: None,
                key_bits: 0,
            })
            .unwrap();
            c.subject = s.into();
            person(&c)
        };
        assert_eq!(named("ĐORĐE ŽIVKOVIĆ-ŠĆEPAN 200012345"), "Đorđe Živković-Šćepan");
        assert_eq!(named("Ana Anić"), "Ana Anić");
    }

    fn sample() -> Vec<u8> {
        use bridge_core::practice::{PracticeState, VirtualCard};
        let mut v = VirtualCard::new(PracticeState::create().unwrap());
        let certs = bridge_core::CardEdge::open(&mut v).unwrap().certificates().unwrap();
        certs[0].der.clone()
    }
}

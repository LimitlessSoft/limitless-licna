//! The page for checking signatures: one opens a signed PDF and sees who
//! signed it and whether that can be trusted.

use super::pages::{day, spinner, stamp};
use super::sign::{aside, news};
use super::{App, Page};
use crate::theme::*;
use crate::words;
use bridge_documents::later::Later;
use bridge_documents::revoked::Revocation;
use bridge_documents::verify::{self, Issuer, Kind, Report, Signature, Term, Verdict, Whole};
use bridge_documents::Problem;
use limitless_ui::prelude::{Badge, Card, Color, Container, Stack};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

/// The document being checked, or the last one that was.
#[derive(Default)]
pub(super) struct Checked {
    working: Option<(PathBuf, mpsc::Receiver<Result<Report, Problem>>)>,
    done: Option<(PathBuf, Report)>,
    /// Counts what happened here.
    pub(super) change: u64,
}

/// One thing that was looked at. None says something without judging.
type Fact = (Option<Verdict>, String);

const GOOD: Option<Verdict> = Some(Verdict::Valid);
const UNSURE: Option<Verdict> = Some(Verdict::Unknown);
const WRONG: Option<Verdict> = Some(Verdict::Invalid);

fn colors(v: Verdict) -> (Color, Color) {
    match v {
        Verdict::Valid => (ACCENT, ACCENT_SOFT),
        Verdict::Unknown => (WARN, WARN_SOFT),
        Verdict::Invalid => (BAD, BAD_SOFT),
    }
}

fn verdict_chip(v: Verdict) -> Badge {
    let (fg, bg) = colors(v);
    let text = match v {
        Verdict::Valid => "Važi",
        Verdict::Unknown => "Nije potvrđen",
        Verdict::Invalid => "Ne važi",
    };
    chip(text, fg, bg)
}

fn time(t: i64) -> String {
    stamp(t, "%-d.%-m.%Y. u %H:%M")
}

/// What can be said about the document itself.
fn about_document(s: &Signature) -> Fact {
    let (v, text) = match (s.whole, s.later) {
        (Whole::Unreadable, _) => (WRONG, "Potpis je oštećen i ne može da se pročita."),
        (Whole::No, _) => (WRONG, "Dokument je menjan posle potpisivanja, ili potpis nije za ovaj dokument."),
        (Whole::Unknown, _) => (UNSURE, "Potpis je napravljen na način koji Lična ne ume da proveri."),
        (_, Later::Changed) => (WRONG, "Strane dokumenta su promenjene posle ovog potpisa."),
        _ if s.forbidden => (WRONG, "Posle ovog potpisa je dodato nešto što potpisnik nije dozvolio."),
        (_, Later::Nothing) => (GOOD, "Dokument nije menjan posle potpisivanja."),
        (_, Later::Signatures) => (GOOD, "Dokument nije menjan. Posle ovog potpisa su dodati samo novi potpisi."),
        (_, Later::Filled) => (UNSURE, "Posle ovog potpisa su popunjena polja obrasca. To nije deo onoga što je potpisano."),
        (_, Later::Added) => {
            (UNSURE, "Strane su iste, ali je posle ovog potpisa na njih nešto dodato, na primer tekst, slika ili beleška. To nije deo onoga što je potpisano.")
        }
    };
    (v, text.into())
}

fn facts(s: &Signature) -> Vec<Fact> {
    let mut all = vec![about_document(s)];
    let Some(cert) = &s.cert else { return all };
    if s.weak {
        all.push((UNSURE, "Potpis koristi zastareo algoritam (SHA-1), koji danas može da se falsifikuje.".into()));
    }
    if s.misused {
        all.push((UNSURE, "Sertifikat nije namenjen potpisivanju.".into()));
    }
    all.push(match &s.issuer {
        Issuer::Qualified(who) => (GOOD, format!("Sertifikat je izdao kvalifikovani izdavalac sa državne liste: {who}.")),
        Issuer::Former(who) => (UNSURE, format!("Izdavalac {who} tada nije bio kvalifikovan prema državnoj listi.")),
        Issuer::Unknown => {
            (UNSURE, format!("Izdavalac „{}“ nije na državnoj listi Srbije, pa nije potvrđeno ko je potpisao.", cert.issuer))
        }
    });
    let when = if s.proven().is_some() { "u vreme potpisivanja" } else { "sada" };
    all.push(match s.term {
        Term::Valid => (GOOD, format!("Sertifikat važi od {} do {}", day(cert.not_before), day(cert.not_after))),
        Term::Expired => {
            (UNSURE, format!("Sertifikat je istekao {} Bez vremenskog žiga se ne zna da li je dokument potpisan pre toga.", day(cert.not_after)))
        }
        Term::NotYet => (UNSURE, format!("Sertifikat {when} još ne važi, tek od {} Proverite datum na računaru.", day(cert.not_before))),
    });
    match s.revocation {
        Revocation::Good { at } => all.push((GOOD, format!("Sertifikat nije opozvan, prema izdavaocu {}.", time(at)))),
        Revocation::Revoked { since, hold } => {
            let what = if hold { "suspendovan" } else { "opozvan" };
            let v = if s.is_revoked() { WRONG } else { GOOD };
            let after = if s.is_revoked() { "" } else { " To je bilo posle potpisivanja, pa potpis i dalje važi." };
            all.push((v, format!("Sertifikat je {what} {}.{after}", time(since))));
        }
        // Nobody to ask: the issuer isn't one whose word counts.
        Revocation::Unchecked if s.issuer == Issuer::Unknown => {}
        Revocation::Unchecked if s.term == Term::Expired || cert.not_after < chrono::Utc::now().timestamp() => {
            all.push((UNSURE, "Izdavalac više ne daje podatke o opozivu ovog sertifikata, jer je istekao.".into()));
        }
        Revocation::Unchecked => {
            let text = "Nije moglo da se proveri da li je sertifikat opozvan. Proverite vezu sa internetom, pa pokušajte ponovo.";
            all.push((UNSURE, text.into()));
        }
    }
    all.push(match &s.mark {
        Some(m) if m.trusted => (GOOD, format!("Vremenski žig potvrđuje da je potpisano najkasnije {} ({}).", time(m.time), m.by)),
        Some(_) => (None, "Vremenski žig nije od kvalifikovanog izdavaoca, pa se ne računa.".into()),
        None => (None, "Potpis nema vremenski žig. Vreme potpisa je sa računara potpisnika.".into()),
    });
    all
}

fn fact((v, text): &Fact) -> Stack {
    let color = v.map_or(MUTED, |v| colors(v).0);
    line(&[&Badge::dot().color(color), &label(text).size(14.5)], Some(1))
}

fn kind(s: &Signature) -> &'static str {
    match s.kind {
        Kind::QualifiedSignature => "Kvalifikovani elektronski potpis",
        Kind::QualifiedSeal => "Kvalifikovani elektronski pečat",
        Kind::WithQualified => "Elektronski potpis sa kvalifikovanim sertifikatom",
        Kind::Other => "Elektronski potpis",
    }
}

fn signature(n: usize, s: &Signature) -> Card {
    let name = s.cert.as_ref().map_or(format!("Potpis {n}"), words::person);
    let when = s.proven().or(s.claimed).map_or("vreme nije navedeno".into(), time);
    // Only a signature that holds is called what it says it is.
    let what = if s.verdict() == Verdict::Valid { kind(s) } else { "Elektronski potpis" };
    let area = paper(&[&line(&[&two_lines(&name, &format!("{what}, {when}")), &verdict_chip(s.verdict())], Some(0))]);
    area.add(&rule().margin(4.0));
    facts(s).iter().for_each(|f| area.add(&fact(f)));
    area
}

/// The answer for the whole document, in one sentence and one more.
fn answer(r: &Report) -> (Option<Verdict>, &'static str, &'static str) {
    let all = &r.signatures;
    let Some(worst) = all.iter().map(Signature::verdict).max() else {
        let text = "U ovom PDF-u nema elektronskog potpisa. Slika potpisa na strani nije elektronski potpis.";
        return (None, "Dokument nije potpisan", text);
    };
    let one = all.len() == 1;
    // What the last signature doesn't cover, nobody signed.
    let loose = all.last().is_some_and(|s| s.later > Later::Signatures);
    match worst {
        Verdict::Valid if loose => (
            UNSURE,
            if one { "Potpis važi, ali je dokument posle dopunjen" } else { "Potpisi važe, ali je dokument posle dopunjen" },
            "Ono što je dodato posle poslednjeg potpisa niko nije potpisao.",
        ),
        Verdict::Valid => (
            GOOD,
            if one { "Potpis važi" } else { "Svi potpisi važe" },
            "Dokument je onakav kakav je potpisan, a sertifikati su provereni.",
        ),
        Verdict::Unknown => (
            UNSURE,
            if one { "Potpis nije potvrđen" } else { "Nisu svi potpisi potvrđeni" },
            "To ne znači da je dokument lažan, ali nešto nije moglo da se proveri. Razlog je niže, označen žutom bojom.",
        ),
        Verdict::Invalid => (
            WRONG,
            if one { "Potpis ne važi" } else { "Neki potpisi ne važe" },
            "Ne oslanjajte se na ovaj dokument. Razlog je niže, označen crvenom bojom.",
        ),
    }
}

impl App {
    pub(super) fn check_page(&self) -> Stack {
        let under = "Saznajte ko je potpisao PDF, da li je posle menjan i da li je sertifikat potpisnika ispravan.";
        let page = column(14.0, &[&title("Provera potpisa", under)]);
        let checked = self.0.checked.borrow();
        if checked.working.is_some() {
            page.add(&paper(&[&spinner("Proveravam potpise i pitam izdavaoce sertifikata…")]));
            return page;
        }
        let Some((path, report)) = &checked.done else {
            let text = "Dokument ostaje na ovom računaru. Izdavaocu sertifikata se šalje samo broj sertifikata, da bi rekao da li je opozvan.";
            let pick = primary("Izaberi potpisan PDF…", self.act(App::pick_signed));
            page.add(&paper(&[&subtitle("Izaberite dokument"), &muted(text), &gap(4.0), &line(&[&pick], None)]));
            return page;
        };
        let (v, head, text) = answer(report);
        let (fg, bg) = v.map_or((MUTED, QUIET), colors);
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let again = {
            let path = path.clone();
            button("Proveri ponovo", self.act(move |me| me.check_file(path.clone())))
        };
        let other = primary("Drugi dokument…", self.act(App::pick_signed));
        let show = {
            let path = path.clone();
            button("Otvori dokument", self.act(move |me| me.show_file(&path)))
        };
        page.add(&paper(&[&chip(&name, fg, bg), &subtitle(head), &muted(text), &gap(4.0), &line(&[&other, &again, &show], None)]));
        if report.list_old {
            page.add(&warning("Lista izdavalaca u programu je zastarela. Instalirajte noviju verziju programa Lična."));
        }
        for (n, s) in report.signatures.iter().enumerate() {
            page.add(&signature(n + 1, s));
        }
        page.add(&muted(format!(
            "Provereno prema listi kvalifikovanih izdavalaca Ministarstva informisanja i telekomunikacija od {} \
             Rezultat služi za informisanje i nije zvanična potvrda.",
            day(report.list_issued)
        )));
        page
    }

    fn pick_signed(&self) {
        let pick = rfd::FileDialog::new().set_title("Izaberite potpisan dokument").add_filter("PDF", &["pdf", "PDF"]).pick_file();
        if let Some(path) = pick {
            self.check_file(path);
        }
    }

    pub(super) fn check_file(&self, path: PathBuf) {
        self.0.page.set(Page::Check);
        self.0.scroll.scroll_to_top();
        let from = path.clone();
        let work = aside(&self.0.shared, move || verify::verify(&std::fs::read(from).map_err(|_| Problem::NotPdf)?));
        let mut checked = self.0.checked.borrow_mut();
        checked.working = Some((path, work));
        checked.change += 1;
        drop(checked);
        self.refresh();
    }

    pub(super) fn poll_check(&self) {
        let mut checked = self.0.checked.borrow_mut();
        let Some(r) = checked.working.as_ref().and_then(|(_, rx)| news(rx)) else { return };
        let path = checked.working.take().map(|(p, _)| p).unwrap_or_default();
        checked.change += 1;
        match r {
            Ok(report) => checked.done = Some((path, report)),
            Err(e) => {
                checked.done = None;
                let text = match e {
                    Problem::Encrypted => "Dokument je zaključan lozinkom, pa ne može da se proveri.".into(),
                    e => words::problem(&e),
                };
                self.0.shared.lock().toast = Some((text, false));
            }
        }
    }

    /// Checks right away, for a picture.
    pub(super) fn check_for_picture(&self, path: &Path) {
        let report = std::fs::read(path).ok().and_then(|b| verify::verify(&b).ok());
        self.0.checked.borrow_mut().done = report.map(|r| (path.to_owned(), r));
    }
}

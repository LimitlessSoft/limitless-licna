//! The pages about the card, connected apps, browsers and activity.

use super::dialogs::Work;
use super::sign::Signer;
use super::{App, Page};
use crate::api;
use crate::browsers::{self, Browser, State};
use crate::service::{Computer, Fix};
use crate::state::Server;
use crate::theme::*;
use crate::words;
use bridge_core::cert::Validity;
use bridge_core::readers::{CardState, CardView, Reader};
use bridge_core::store::{Activity, AppKey};
use bridge_core::{store, CertInfo, Error};
use limitless_ui::prelude::{Align, Card, Container, Loader, Stack, Widget};
use std::path::{Path, PathBuf};

/// Everything a page shows. The page is made again when this changes.
#[derive(PartialEq)]
pub(super) enum View {
    Looking,
    Cards {
        readers: Vec<Reader>,
        problem: Option<Error>,
        deleting: bool,
        computer: Computer,
        fixing: bool,
        /// Certificates say how many days they have left.
        today: i64,
    },
    Apps { apps: Vec<AppKey>, enabled: bool, port: Option<u16>, failed: Option<String> },
    Browsers { module: PathBuf, ready: bool, can_prepare: bool, found: Vec<(Browser, State)>, fixing: bool },
    /// `change` counts what was done to the document and what is on it.
    Sign { change: u64, signers: Vec<Signer>, busy: bool },
    /// Counts like the one above.
    Check(u64),
    Activity(Vec<Activity>),
}

pub(super) fn spinner(text: &str) -> Stack {
    line(&[&Loader::new().size(18.0), &muted(text)], Some(1))
}

impl App {
    /// What there is to show on a page right now.
    pub(super) fn look(&self, page: Page) -> View {
        let g = self.0.shared.lock();
        match page {
            Page::Cards if !g.scanned => View::Looking,
            Page::Cards => View::Cards {
                readers: g.readers.clone(),
                problem: g.problem.clone(),
                deleting: g.settings.allow_deleting,
                computer: Computer::look(),
                fixing: g.fixing,
                today: chrono::Utc::now().timestamp() / 86400,
            },
            Page::Apps => {
                let (port, failed) = match &g.server {
                    Server::On(p) => (Some(*p), None),
                    Server::Failed(e) => (None, Some(e.clone())),
                    Server::Off => (None, None),
                };
                View::Apps { apps: g.settings.apps.clone(), enabled: g.settings.api_enabled, port, failed }
            }
            Page::Browsers => {
                let fixing = g.fixing;
                drop(g);
                let module = store::folder().join(module_name());
                let found = browsers::all().into_iter().map(|b| (b.look(&module), b)).map(|(s, b)| (b, s)).collect();
                View::Browsers { ready: module.exists(), can_prepare: has_module(), module, found, fixing }
            }
            Page::Sign => {
                let signers = Signer::all(&g);
                drop(g);
                View::Sign { change: self.0.desk.borrow().change + self.0.bench.borrow().change, signers, busy: self.0.job.borrow().is_some() }
            }
            Page::Check => View::Check(self.0.checked.borrow().change),
            Page::Activity => View::Activity(g.settings.activity.clone()),
        }
    }

    pub(super) fn page(&self, view: &View) -> Stack {
        match view {
            View::Looking => self.cards(&[&spinner("Tražim čitače kartica…")]),
            View::Cards { readers, problem, deleting, computer, fixing, .. } => {
                let page = self.cards(&[]);
                if readers.is_empty() {
                    page.add(&self.no_reader(problem.clone(), *computer, *fixing));
                }
                for r in readers {
                    page.add(&self.reader(r));
                }
                let toggle = self.on_switch(|me, on| me.0.shared.change(|s| s.allow_deleting = on));
                page.add(&paper(&[&switch(
                    *deleting,
                    "Dozvoli programima da brišu sa kartica",
                    "Dok je isključeno, ključevi i sertifikati su bezbedni. Obrisan ključ ne može da se vrati.",
                    toggle,
                )]));
                page
            }
            View::Apps { apps, enabled, port, failed } => self.apps(apps, *enabled, *port, failed.as_deref()),
            View::Browsers { module, ready, can_prepare, found, fixing } => {
                self.browsers(module, *ready, *can_prepare, found, *fixing)
            }
            View::Sign { signers, busy, .. } => self.sign_page(signers, *busy),
            View::Check(_) => self.check_page(),
            View::Activity(list) => self.activity(list),
        }
    }

    pub(super) fn on_switch(&self, f: impl Fn(&App, bool) + 'static) -> impl Fn(bool) + 'static {
        let me = std::rc::Rc::downgrade(&self.0);
        move |on| {
            if let Some(me) = me.upgrade() {
                f(&App(me), on);
            }
        }
    }

    // ---- My card ----

    fn cards(&self, first: &[&dyn Widget]) -> Stack {
        let page = column(14.0, &[&title("Moja kartica", "Pogledajte šta je na ličnoj karti i proverite PIN.")]);
        first.iter().for_each(|w| page.add(*w));
        page
    }

    fn no_reader(&self, problem: Option<Error>, computer: Computer, fixing: bool) -> Card {
        let (head, text, fix) = no_reader_text(problem, computer);
        let area = paper(&[&subtitle(head), &muted(text)]);
        if let Some(fix) = fix {
            let go = primary(fix.button(), self.act(move |me| {
                fix.start(&me.0.shared);
                me.refresh();
            }));
            go.set_enabled(!fixing);
            let row = line(&[&go], None);
            if fixing {
                let wait = spinner("Radim na tome. Potražite prozor za lozinku.");
                row.add(&wait);
                row.set_grow(&wait, 1.0);
            }
            area.add(&gap(4.0));
            area.add(&row);
        }
        area
    }

    fn reader(&self, r: &Reader) -> Card {
        match &r.card {
            CardState::Empty => {
                paper(&[&subtitle(&r.name), &muted("Nema kartice. Stavite ličnu kartu u čitač, sa čipom napred.")])
            }
            CardState::Problem(e) => paper(&[&subtitle(&r.name), &warning(&words::error(e))]),
            CardState::Ready(v) => self.card(r, v),
        }
    }

    fn card(&self, r: &Reader, v: &CardView) -> Card {
        let locked = v.tries_left == Some(0);
        let who = v.certs.first().map_or("Kartica bez sertifikata", |c| c.subject.as_str());
        let tries = match v.tries_left {
            Some(0) => chip("PIN je zaključan", BAD, BAD_SOFT),
            Some(1) => chip("Još jedan pokušaj za PIN", BAD, BAD_SOFT),
            Some(n) => chip(&format!("Preostalo pokušaja za PIN: {n}"), ACCENT, ACCENT_SOFT),
            None => chip("Broj pokušaja za PIN nije poznat", MUTED, QUIET),
        };
        let reader = r.name.clone();
        let check = primary("Proveri PIN", self.act(move |me| me.ask_pin(&reader, Work::Check)));
        check.set_enabled(!locked);
        let about =
            column(8.0, &[&subtitle("Lična karta"), &muted(format!("Čitač: {}", r.name)), &tries, &gap(4.0), &check]);
        let top = line(&[&card_picture(who), &about], Some(1)).spacing(22.0).content_align(Align::Start);
        let area = paper(&[&top]);
        if locked {
            let text = "PIN ove kartice je zaključan. Obratite se stanici MUP-a koja je izdala ličnu kartu da ga otključa.";
            area.add(&problem(text));
        }
        for c in &v.certs {
            area.add(&rule().margin(4.0));
            area.add(&self.cert_row(r, c, locked));
        }
        area
    }

    fn cert_row(&self, r: &Reader, c: &CertInfo, locked: bool) -> Stack {
        let valid = match c.validity() {
            Validity::Expired => chip("Istekao", BAD, BAD_SOFT),
            Validity::NotYet => chip("Još ne važi", WARN, WARN_SOFT),
            Validity::Valid { days_left } if days_left < 60 => {
                chip(&format!("Dana do isteka: {days_left}"), WARN, WARN_SOFT)
            }
            Validity::Valid { .. } => chip(&format!("Važi do {}", day(c.not_after)), ACCENT, ACCENT_SOFT),
        };
        let (reader, cert) = (r.name.clone(), Box::new(c.clone()));
        let sign = button("Probni potpis", self.act(move |me| me.ask_pin(&reader, Work::TrySign(cert.clone()))));
        sign.set_enabled(c.key_fid.is_some() && !locked);
        let cert = c.clone();
        let details = button("Detalji", self.act(move |me| me.details(&cert)));
        line(&[&two_lines(words::purpose(c), &format!("Izdavalac: {}", c.issuer)), &valid, &sign, &details], Some(0))
    }

    // ---- Connected apps ----

    fn apps(&self, apps: &[AppKey], enabled: bool, port: Option<u16>, failed: Option<&str>) -> Stack {
        let state = match (port, failed) {
            (Some(p), _) => format!("Uključena na http://127.0.0.1:{p}. Dostupna je samo sa ovog računara."),
            (_, Some(e)) => format!("Pokretanje nije uspelo: {e}"),
            _ => "Isključena. Nijedna aplikacija ne može do kartice preko ove veze.".into(),
        };
        let toggle = self.on_switch(|me, on| {
            let shared = &me.0.shared;
            shared.change(|s| s.api_enabled = on);
            if on {
                api::start(shared);
            } else {
                api::stop(shared);
            }
            me.refresh();
        });

        let connect = primary("Poveži aplikaciju", self.act(App::new_app));
        let with_key = paper(&[&line(&[&subtitle("Aplikacije sa ključem"), &connect], Some(0))]);
        if apps.is_empty() {
            let text = "Još nema nijedne. Svaka dobija svoj ključ, pa jednu možete da uklonite bez uticaja na ostale.";
            with_key.add(&muted(text));
        }
        for a in apps {
            let (name, hash) = (a.name.clone(), a.key_hash.clone());
            let remove = button("Ukloni", self.act(move |me| me.remove_app(&name, &hash)));
            let used = a.last_used.map_or("nije korišćena".into(), |t| format!("poslednji put {}", moment(t)));
            let place = a.origin.as_deref().unwrap_or("Program na ovom računaru");
            with_key.add(&rule().margin(4.0));
            with_key.add(&line(&[&two_lines(&a.name, &format!("{place}, {used}")), &remove], Some(0)));
        }

        let writers = paper(&[
            &subtitle("Za programere"),
            &muted("Ključ se šalje kao „Authorization: Bearer …“. Sve se razmenjuje kao JSON, na engleskom."),
        ]);
        for (call, what) in [
            ("GET /v1/status", "Da li Lična radi? Ne traži ključ."),
            ("GET /v1/readers", "Čitači i da li je kartica u njima."),
            ("GET /v1/certificates", "Sertifikati na kartici, svaki sa svojim ID-jem."),
            ("POST /v1/sign", "certificate_id, data ili digest, algorithm, reason."),
            ("POST /v1/verify", "Proverava potpis prema sertifikatu."),
        ] {
            let call = wide(170.0, &label(call).size(14.0));
            writers.add(&line(&[&call, &muted(what)], Some(1)));
        }
        let example = format!(
            "curl http://127.0.0.1:{}/v1/sign -H \"Authorization: Bearer VAŠ_KLJUČ\" \\\n  -d '{{\"certificate_id\":\"ID\",\"algorithm\":\"RS256\",\"data\":\"aGVsbG8=\",\"reason\":\"Test\"}}'",
            port.unwrap_or(8732)
        );
        writers.add(&code(&example));
        writers.add(&button("Kopiraj primer", self.act(move |me| me.copy(&example, "Kopirano"))));

        let under = "Dozvolite svojim programima i sajtovima da koriste karticu. Svaki potpis odobravate PIN-om.";
        let connection = paper(&[&switch(enabled, "Veza sa aplikacijama", &state, toggle)]);
        column(14.0, &[&title("Povezane aplikacije", under), &connection, &with_key, &writers])
    }

    // ---- Browsers ----

    fn browsers(
        &self,
        module: &Path,
        ready: bool,
        can_prepare: bool,
        found: &[(Browser, State)],
        fixing: bool,
    ) -> Stack {
        let page = column(14.0, &[&title("Pregledači", "Prijavite se na sajtove svojom karticom.")]);
        if !can_prepare && !ready {
            let text = "Nedostaje fajl modula. Trebalo bi da bude pored programa Lična.";
            page.add(&warning(text));
            return page;
        }
        for (b, state) in found {
            page.add(&self.browser(b, *state, module, fixing));
        }
        let by_button = !found.is_empty();
        if by_button {
            page.add(&muted("Pregledači instalirani kao Flatpak ili Snap još ne mogu da koriste karticu."));
        }
        let head = if by_button { "Drugi programi" } else { "Korak 1: Pripremite bezbednosni modul" };
        let area = paper(&[&subtitle(head)]);
        let install = |text| {
            let to = module.to_owned();
            button(text, self.act(move |me| me.install(&to)))
        };
        if ready {
            if by_button {
                area.add(&muted("Programu koji podržava PKCS#11 module navedite ovu putanju:"));
            }
            let place = module.display().to_string();
            area.add(&code(&place));
            let row = line(&[&button("Kopiraj putanju", self.act(move |me| me.copy(&place, "Kopirano")))], None);
            if can_prepare {
                row.add(&install("Pripremi ponovo"));
            }
            area.add(&row);
        } else {
            area.add(&muted("Mali fajl koji programi učitavaju stavlja se na mesto koje se ne menja."));
            area.add(&install("Pripremi modul"));
        }
        page.add(&area);
        if !by_button {
            page.add(&by_hand());
            if cfg!(windows) {
                page.add(&muted("Na Windowsu kartica za sada radi samo u Firefoxu. Chrome, Edge i slični pregledači još ne mogu da je koriste."));
            }
        }
        page
    }

    fn browser(&self, b: &Browser, state: State, module: &Path, fixing: bool) -> Card {
        let area = paper(&[&subtitle(b.name)]);
        if b.shared() {
            let text = "Zajedničko za Chrome, Chromium, Edge, Brave i Vivaldi. Važi i za one koje instalirate kasnije.";
            area.add(&muted(text));
        }
        let change = |add| {
            let (b, module) = (b.clone(), module.to_owned());
            self.act(move |me| me.change_browser(&b, &module, add))
        };
        if state == State::Set {
            area.add(&chip("Podešeno", ACCENT, ACCENT_SOFT));
            area.add(&muted("Otvorite sajt koji traži karticu. Pregledač će sam tražiti PIN."));
            // The change itself is refused while the browser is open.
            let remove = button(&format!("Ukloni iz pregledača {}", b.short()), change(false));
            remove.set_enabled(!fixing);
            area.add(&remove);
            return area;
        }
        if state == State::Open {
            let text = format!("{} je otvoren. Prvo zatvorite sve njegove prozore, pa pritisnite dugme.", b.short());
            area.add(&warning(&text));
        }
        let add = primary(&format!("Podesi {}", b.short()), change(true));
        add.set_enabled(state == State::NotSet && !fixing);
        area.add(&add);
        area
    }

    fn change_browser(&self, b: &Browser, module: &Path, add: bool) {
        self.0.shared.lock().fixing = true;
        let (me, b, module) = (self.0.shared.clone(), b.clone(), module.to_owned());
        std::thread::spawn(move || {
            let r = if add { put_module(&module).and_then(|()| b.set_up(&module)) } else { b.remove(&module) };
            me.lock().fixing = false;
            match r {
                Ok(()) if add => me.toast(format!("{} je podešen. Sada možete da ga otvorite", b.short()), true),
                Ok(()) => me.toast(format!("Uklonjeno iz pregledača {}", b.short()), true),
                Err(e) => me.toast(e, false),
            }
        });
        self.refresh();
    }

    fn install(&self, to: &Path) {
        match put_module(to) {
            Ok(()) => self.0.shared.toast("Modul je spreman", true),
            Err(e) => self.0.shared.toast(e, false),
        }
    }

    // ---- Activity ----

    fn activity(&self, list: &[Activity]) -> Stack {
        let under = "Za šta je kartica korišćena ovde i u povezanim aplikacijama. Pregledači nisu na spisku.";
        let area = paper(&[]);
        if list.is_empty() {
            area.add(&muted("Još nema ničega. Ovde se vide potpisi, provere PIN-a i odbijeni zahtevi."));
        }
        for (i, a) in list.iter().enumerate() {
            if i > 0 {
                area.add(&rule().margin(4.0));
            }
            let done =
                if a.ok { chip("Uspelo", ACCENT, ACCENT_SOFT) } else { chip("Nije uspelo", BAD, BAD_SOFT) };
            area.add(&line(&[&two_lines(&a.what, &a.who), &muted(moment(a.time)).wrap(false), &done], Some(0)));
        }
        let page = column(14.0, &[&title("Aktivnost", under), &area]);
        if !list.is_empty() {
            let clear = self.act(|me| me.0.shared.change(|s| s.activity.clear()));
            page.add(&button("Obriši aktivnost", clear));
        }
        page
    }
}

/// What to say when there is no real reader, and the button that helps.
fn no_reader_text(problem: Option<Error>, pc: Computer) -> (&'static str, String, Option<Fix>) {
    match problem {
        Some(Error::ServiceUnavailable) if pc.can_turn_on => (
            "Čitači kartica su isključeni na ovom računaru",
            "Uključite ih da biste koristili karticu. Računar će tražiti lozinku, a ostaju uključeni i posle restarta.".into(),
            Some(Fix::TurnOn),
        ),
        Some(Error::ServiceUnavailable) if cfg!(target_os = "linux") => (
            "Čitači kartica su isključeni na ovom računaru",
            "Uključite sistemski servis „pcscd“. Čitač će se zatim sam pojaviti ovde.".into(),
            None,
        ),
        None if pc.driver_missing && pc.can_add_driver => (
            "Još jedan korak za USB čitače kartica",
            "Ovaj računar još ne podržava USB čitače kartica. Dugme instalira besplatan paket „ccid“. Računar će tražiti lozinku.".into(),
            Some(Fix::AddDriver),
        ),
        None if pc.driver_missing => (
            "Još jedan korak za USB čitače kartica",
            "Ovaj računar još ne podržava USB čitače kartica. Instalirajte paket „ccid“ (na nekim sistemima „libccid“).".into(),
            None,
        ),
        Some(Error::ServiceUnavailable) | None => (
            "Čitač kartica nije pronađen",
            "Priključite USB čitač i stavite ličnu kartu u njega. Sam će se pojaviti ovde.".into(),
            None,
        ),
        Some(e) => ("Čitači kartica nisu dostupni", words::error(&e), None),
    }
}

pub(super) fn stamp(t: i64, format: &str) -> String {
    chrono::DateTime::from_timestamp(t, 0)
        .map(|d| d.with_timezone(&chrono::Local).format(format).to_string())
        .unwrap_or_default()
}

pub(super) fn day(t: i64) -> String {
    stamp(t, "%-d.%-m.%Y.")
}

fn moment(t: i64) -> String {
    stamp(t, "%-d.%-m. u %H:%M")
}

fn by_hand() -> Card {
    let area = paper(&[&subtitle("Korak 2: Dodajte ga u Firefox")]);
    for (n, step) in [
        "Otvorite Podešavanja, pa Privatnost i bezbednost.",
        "Pri dnu, u odeljku Sertifikati, izaberite Bezbednosni uređaji.",
        "Izaberite Učitaj. Za ime unesite Licna i nalepite putanju iz koraka 1.",
        "Otvorite sajt koji traži karticu. Firefox će sam tražiti PIN.",
    ]
    .iter()
    .enumerate()
    {
        let number = strong(format!("{}.", n + 1)).color(ACCENT);
        area.add(&line(&[&number, &label(*step)], Some(1)).content_align(Align::Start));
    }
    area
}

/// After an update: programs that already load the module get the new one, and
/// the practice card earlier versions made is cleared away.
pub fn tidy_up() {
    std::thread::spawn(|| {
        let module = store::folder().join(module_name());
        // Left behind when a program had the module open during an update.
        let _ = std::fs::remove_file(module.with_extension("new"));
        if let (Ok(old), Some(Ok(new))) = (std::fs::read(&module), read_module()) {
            if old != new {
                let _ = put_module(&module);
            }
        }
        let _ = std::fs::remove_file(store::folder().join("practice-card.json"));
    });
}

/// Puts the module where programs load it from. An older copy that is there
/// stays when the one next to this program is missing.
fn put_module(to: &Path) -> Result<(), String> {
    let Some(new) = read_module() else {
        return if to.exists() { Ok(()) } else { Err("Nedostaje fajl modula".into()) };
    };
    // Swap the file in whole: a browser may have the old one open.
    let tmp = to.with_extension("new");
    std::fs::create_dir_all(store::folder())
        .and_then(|_| std::fs::write(&tmp, new?))
        .and_then(|_| std::fs::rename(&tmp, to))
        .map_err(|e| format!("Priprema modula nije uspela: {e}"))
}

fn module_name() -> &'static str {
    if cfg!(windows) {
        "card_bridge_pkcs11.dll"
    } else if cfg!(target_os = "macos") {
        "libcard_bridge_pkcs11.dylib"
    } else {
        "libcard_bridge_pkcs11.so"
    }
}

/// The module inside this program, when it was built as one file.
#[cfg(feature = "one-file")]
const INSIDE: Option<&[u8]> = Some(include_bytes!(env!("LICNA_MODULE")));
#[cfg(not(feature = "one-file"))]
const INSIDE: Option<&[u8]> = None;

/// The module next to this program.
fn module_beside() -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?.with_file_name(module_name());
    p.exists().then_some(p)
}

fn has_module() -> bool {
    INSIDE.is_some() || module_beside().is_some()
}

fn read_module() -> Option<std::io::Result<Vec<u8>>> {
    INSIDE.map(|m| Ok(m.to_vec())).or_else(|| module_beside().map(std::fs::read))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_missing_piece_gets_its_button() {
        let pc = |can_turn_on, driver_missing, can_add_driver| Computer { can_turn_on, driver_missing, can_add_driver };
        let fix = |problem, pc| no_reader_text(problem, pc).2;
        assert_eq!(fix(Some(Error::ServiceUnavailable), pc(true, true, true)), Some(Fix::TurnOn));
        assert_eq!(fix(None, pc(true, true, true)), Some(Fix::AddDriver));
        assert_eq!(fix(None, pc(true, true, false)), None);
        assert_eq!(fix(None, pc(true, false, true)), None);
        assert_eq!(fix(Some(Error::CardBusy), pc(true, true, true)), None);
    }
}

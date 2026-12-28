//! Everything that opens on top of a page, and the prompt for a signature.

use super::pages::day;
use super::App;
use crate::state::{Pending, APPROVAL_TIME};
use crate::theme::*;
use crate::words;
use bridge_core::card::pin_is_valid;
use bridge_core::crypto::{Algorithm, Hash};
use bridge_core::readers::{self, CardState};
use bridge_core::{practice, CertInfo};
use limitless_ui::prelude::{
    self as ui, every, Alert, Align, Button, Container, DialogSize, Loader, Sizing, Stack, TextBox, Timer, Widget,
};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

/// The dialog on screen.
pub(super) enum Dialog {
    /// Card work that needs the PIN.
    Pin { form: PinForm, work: Work },
    NewApp(NewApp),
    /// Nothing in it changes. `sticky`: only its buttons close it.
    Still { window: ui::Dialog, sticky: bool },
}

#[derive(Clone)]
pub(super) enum Work {
    Check,
    TrySign(Box<CertInfo>),
    /// Signs the document on the desk and saves it here.
    SignDocument { cert: Box<CertInfo>, to: PathBuf },
}

pub(super) struct NewApp {
    window: ui::Dialog,
    name: TextBox,
    site: TextBox,
    bad_site: Alert,
    taken: Alert,
    error: Alert,
    main: Button,
}

/// Asks for the PIN: the box itself, what went wrong, and the buttons.
pub(super) struct PinForm {
    window: ui::Dialog,
    reader: String,
    pin: TextBox,
    last_try: Alert,
    error: Alert,
    main: Button,
    other: Button,
    spinner: Loader,
    row: Stack,
}

/// An app waiting for a signature.
pub(super) struct Approval {
    id: u64,
    form: PinForm,
    clock: Timer,
    busy: bool,
}

#[cfg(test)]
impl Approval {
    pub(super) fn window(&self) -> &ui::Dialog {
        &self.form.window
    }
}

impl Dialog {
    pub(super) fn window(&self) -> &ui::Dialog {
        match self {
            Dialog::Pin { form, .. } => &form.window,
            Dialog::NewApp(n) => &n.window,
            Dialog::Still { window, .. } => window,
        }
    }
}

/// A box over the page. Its buttons are part of `content`, because most of
/// them have work to do before it may close.
fn window(width: f32, content: &dyn Widget) -> ui::Dialog {
    // The toolkit keeps 20 around the content.
    ui::Dialog::new("")
        .buttons(Vec::<String>::new())
        .size(DialogSize::Width(width + 40.0))
        .content(content)
        .close_on_backdrop(true)
}

fn hidden_problem(text: &str) -> Alert {
    let a = problem(text);
    a.set_visible(false);
    a
}

/// Something to fill in with its name above it.
pub(super) fn field(name: &str, b: &dyn Widget) -> Stack {
    #[cfg(test)]
    {
        let name = name.to_owned();
        seen::add(seen::Kind::Field, move || name.clone(), b);
    }
    let s = Stack::vertical().spacing(4.0).width(Sizing::Fill);
    s.add(&muted(name));
    s.add(b);
    s
}

impl PinForm {
    fn new(reader: &str, width: f32, top: &Stack, main: Button, other: Button) -> Self {
        let pin = TextBox::new().width(180.0).password(true).digits_only().max_length(8);
        let last_try = hidden_problem("Ovo je poslednji pokušaj. Ako je PIN pogrešan, kartica se zaključava.");
        let error = hidden_problem("");
        let spinner = Loader::new().size(18.0);
        spinner.set_visible(false);
        main.set_enabled(false);
        let rest = gap(0.0);
        let row = line(&[&main, &other, &spinner, &rest], Some(3));
        for w in [&field("PIN", &pin) as &dyn Widget, &last_try, &error, &gap(4.0), &row] {
            top.add(w);
        }
        let window = window(width, top).initial_focus(&pin);
        PinForm { window, reader: reader.to_owned(), pin, last_try, error, main, other, spinner, row }
    }

    fn text(&self) -> Zeroizing<String> {
        Zeroizing::new(self.pin.text())
    }

    fn ready(&self) -> bool {
        self.main.is_enabled()
    }

    fn update(&self, app: &App, busy: bool) {
        self.main.set_enabled(!busy && pin_is_valid(&self.text()));
        self.other.set_enabled(!busy);
        self.pin.set_enabled(!busy);
        self.spinner.set_visible(busy);
        self.last_try.set_visible(app.tries_left(&self.reader) == Some(1));
    }

    fn say(&self, error: Option<&str>) {
        self.error.set_visible(error.is_some());
        if self.error.message() != error.unwrap_or_default() {
            self.error.set_message(error.unwrap_or_default());
        }
    }

    /// Empties the PIN the card just refused, ready for another.
    fn again(&self, error: &str) {
        self.pin.set_text("");
        self.pin.set_enabled(true);
        self.pin.focus();
        self.say(Some(error));
    }

    fn close(&self) {
        self.pin.set_text("");
        self.window.close();
    }
}

impl App {
    // ---- Opening and closing ----

    fn open(&self, d: Dialog) {
        self.close_dialog();
        let me = self.act(App::close_dialog);
        d.window().on_result(move |_, _| me());
        // An app waiting for an answer comes first.
        if self.0.approval.borrow().is_none() {
            d.window().show(&self.0.window);
        }
        *self.0.dialog.borrow_mut() = Some(d);
        self.update_dialog();
    }

    pub(super) fn close_dialog(&self) {
        // Taken out first: closing can call back here.
        let old = self.0.dialog.borrow_mut().take();
        match old {
            Some(Dialog::Pin { form, .. }) => form.close(),
            Some(d) => d.window().close(),
            None => {}
        }
    }

    /// Shows what the card said about the PIN in the open dialog.
    pub(super) fn dialog_refused(&self, error: &str) {
        if let Some(Dialog::Pin { form, .. }) = &*self.0.dialog.borrow() {
            form.again(error);
        }
    }

    pub(super) fn update_dialog(&self) {
        let busy = self.0.job.borrow().is_some();
        match &*self.0.dialog.borrow() {
            Some(Dialog::Pin { form, .. }) => {
                form.update(self, busy);
                // Closing it mustn't hide card work.
                let _ = form.window.clone().dismissable(!busy);
            }
            Some(Dialog::NewApp(n)) => {
                let name = n.name.text().trim().to_string();
                let taken = self.0.shared.lock().settings.apps.iter().any(|a| a.name == name);
                let bad_site = tidy_origin(&n.site.text()).is_err();
                n.taken.set_visible(taken);
                n.bad_site.set_visible(bad_site);
                n.main.set_enabled(!name.is_empty() && !taken && !bad_site);
            }
            Some(Dialog::Still { window, sticky }) => {
                // A stray click beside the dialog mustn't lose a one-time key.
                let _ = window.clone().dismissable(!sticky);
            }
            None => {}
        }
    }

    fn tries_left(&self, reader: &str) -> Option<u8> {
        let g = self.0.shared.lock();
        g.readers.iter().find(|r| r.name == reader).and_then(|r| match &r.card {
            CardState::Ready(v) => v.tries_left,
            _ => None,
        })
    }

    pub(super) fn open_for_picture(&self, show: &str, cert: Option<CertInfo>) {
        match (show, cert) {
            ("pin", _) => self.ask_pin(practice::READER, Work::Check),
            ("details", Some(c)) => self.details(&c),
            ("new-app", _) => self.new_app(),
            ("key", _) => self.show_key(
                "Fakture",
                Zeroizing::new("cb_0123456789abcdef0123456789abcdef0123456789abcdef".into()),
            ),
            _ => {}
        }
    }

    // ---- Dialogs ----

    pub(super) fn ask_pin(&self, reader: &str, work: Work) {
        let (head, text, go) = match &work {
            Work::Check => ("Provera PIN-a", "Ispravan PIN vam vraća i sve pokušaje.".into(), "Proveri"),
            Work::TrySign(c) => (
                "Probni potpis",
                format!(
                    "Potpisuje kratak probni tekst sertifikatom „{}“ i proverava rezultat. Ništa se nigde ne šalje.",
                    words::purpose(c)
                ),
                "Potpiši probni tekst",
            ),
            Work::SignDocument { cert, to } => (
                "Potpisivanje dokumenta",
                format!(
                    "Potpisuje {}. Potpisan dokument se čuva kao „{}“.",
                    words::person(cert),
                    to.file_name().unwrap_or_default().to_string_lossy()
                ),
                "Potpiši",
            ),
        };
        let top = column(8.0, &[&subtitle(head), &muted(text)]);
        let form = PinForm::new(
            reader,
            420.0,
            &top,
            primary(go, self.act(App::submit)),
            button("Otkaži", self.act(App::close_dialog)),
        );
        let (typed, enter) = (self.act(App::update_dialog), self.act(App::submit));
        form.pin.on_change(move |_| typed());
        form.pin.on_submit(move |_| enter());
        self.open(Dialog::Pin { form, work });
    }

    /// Does the card work of the open dialog, if its PIN can be right.
    fn submit(&self) {
        let (reader, pin, work) = match &*self.0.dialog.borrow() {
            Some(Dialog::Pin { form, work }) if form.ready() => {
                form.say(None);
                (form.reader.clone(), form.text(), work.clone())
            }
            _ => return,
        };
        match work {
            Work::Check => {
                self.run("PIN je ispravan", |_| {}, move || {
                    readers::with_card(&reader, |c| c.verify_pin(&pin)).map_err(|e| words::error(&e))
                });
            }
            Work::TrySign(cert) => self.run("Probni potpis je uspeo", |_| {}, move || {
                let digest = Hash::Sha256.digest(b"Licna test");
                let alg = Algorithm::Pkcs1(Hash::Sha256);
                readers::sign_digest(&reader, &cert.der, &pin, alg, &digest).map(|_| ()).map_err(|e| words::error(&e))
            }),
            Work::SignDocument { cert, to } => self.sign_document(reader, *cert, to, pin),
        }
        self.update_dialog();
    }

    pub(super) fn new_app(&self) {
        let name = TextBox::new().width(420.0).placeholder("Fakture").max_length(40);
        let site = TextBox::new().width(420.0).placeholder("https://portal.example").max_length(200);
        let bad_site = hidden_problem("Unesite samo početak adrese, na primer https://portal.example");
        let taken = hidden_problem("Već postoji aplikacija sa ovim imenom.");
        let error = hidden_problem("");
        let main = primary("Napravi ključ", self.act(App::create_key));
        let content = column(
            8.0,
            &[
                &subtitle("Povezivanje aplikacije"),
                &muted("Dobićete ključ koji treba da nalepite u aplikaciju."),
                &field("Ime", &name),
                &field("Adresa sajta, ako radi u pregledaču", &site),
                &bad_site,
                &taken,
                &error,
                &gap(4.0),
                &line(&[&main, &button("Otkaži", self.act(App::close_dialog))], None),
            ],
        );
        for b in [&name, &site] {
            let typed = self.act(App::update_dialog);
            b.on_change(move |_| typed());
        }
        self.open(Dialog::NewApp(NewApp {
            window: window(420.0, &content).initial_focus(&name),
            name,
            site,
            bad_site,
            taken,
            error,
            main,
        }));
    }

    fn create_key(&self) {
        let (name, site) = match &*self.0.dialog.borrow() {
            Some(Dialog::NewApp(n)) => (n.name.text().trim().to_string(), n.site.text()),
            _ => return,
        };
        let Ok(origin) = tidy_origin(&site) else { return };
        match self.0.shared.change(|s| s.add_app(&name, origin)) {
            Ok(key) => {
                self.0.shared.log("Lična", format!("Povezana aplikacija {name}"), true);
                self.show_key(&name, Zeroizing::new(key));
            }
            Err(e) => {
                if let Some(Dialog::NewApp(n)) = &*self.0.dialog.borrow() {
                    n.error.set_message(words::error(&e));
                    n.error.set_visible(true);
                }
            }
        }
    }

    fn show_key(&self, name: &str, key: Zeroizing<String>) {
        let shown = code(&key);
        let copy = primary("Kopiraj ključ", self.act(move |me| me.copy(&key, "Ključ je kopiran")));
        let content = column(
            8.0,
            &[
                &subtitle(&format!("Ključ za aplikaciju {name}")),
                &muted("Kopirajte ga sada, jer se prikazuje samo jednom. Ako ga izgubite, uklonite aplikaciju i povežite je ponovo."),
                &shown,
                &gap(4.0),
                &line(&[&copy, &button("Gotovo", self.act(App::close_dialog))], None),
            ],
        );
        self.open(Dialog::Still { window: window(560.0, &content), sticky: true });
    }

    pub(super) fn remove_app(&self, name: &str, key_hash: &str) {
        let (app, hash) = (name.to_owned(), key_hash.to_owned());
        let text = "Njen ključ odmah prestaje da radi.";
        self.ask_first(&format!("Ukloniti aplikaciju {name}?"), text, "Ukloni aplikaciju", move |me| {
            me.0.shared.change(|s| {
                s.apps.retain(|a| a.key_hash != hash);
                s.log("Lična", format!("Uklonjena aplikacija {app}"), true);
            });
        });
    }

    /// Asks before something that can't be undone.
    pub(super) fn ask_first(&self, head: &str, text: &str, yes: &str, f: impl Fn(&App) + 'static) {
        let go = danger(yes, self.act(move |me| {
            f(me);
            me.close_dialog();
            me.refresh();
        }));
        let content = column(
            8.0,
            &[
                &subtitle(head),
                &muted(text),
                &gap(4.0),
                &line(&[&go, &button("Zadrži", self.act(App::close_dialog))], None),
            ],
        );
        self.open(Dialog::Still { window: window(420.0, &content), sticky: false });
    }

    pub(super) fn details(&self, c: &CertInfo) {
        let content = column(8.0, &[&subtitle(words::purpose(c)), &gap(0.0)]);
        let key =
            if c.key_fid.is_some() { format!("RSA, {} bita", c.key_bits) } else { "Nema ga na ovoj kartici".to_string() };
        for (k, v) in [
            ("Ime", c.subject_full.clone()),
            ("Izdavač", c.issuer.clone()),
            ("Važi", format!("od {} do {}", day(c.not_before), day(c.not_after))),
            ("Privatni ključ", key),
            ("Serijski broj", c.serial.clone()),
            ("Otisak", c.fingerprint.clone()),
            ("ID za aplikacije", c.id.clone()),
        ] {
            let name = wide(120.0, &muted(k));
            content.add(&line(&[&name, &label(v).selectable(true)], Some(1)).content_align(Align::Start));
        }
        content.add(&gap(4.0));
        let (cert, id) = (c.clone(), c.id.clone());
        content.add(&line(
            &[
                &primary("Sačuvaj sertifikat…", self.act(move |me| me.save(&cert))),
                &button("Kopiraj ID", self.act(move |me| me.copy(&id, "Kopirano"))),
                &button("Zatvori", self.act(App::close_dialog)),
            ],
            None,
        ));
        self.open(Dialog::Still { window: window(560.0, &content), sticky: false });
    }

    fn save(&self, c: &CertInfo) {
        let pick = rfd::FileDialog::new().set_file_name(format!("{}.pem", c.subject)).save_file();
        if let Some(path) = pick {
            match std::fs::write(&path, c.pem()) {
                Ok(()) => self.0.shared.toast("Sertifikat je sačuvan", true),
                Err(e) => self.0.shared.toast(format!("Čuvanje nije uspelo: {e}"), false),
            }
        }
    }

    // ---- An app wants a signature ----

    /// Shows the oldest request, over anything else that is open.
    pub(super) fn show_approval(&self) {
        let first = self.0.shared.lock().pending.first().cloned();
        let shown = self.0.approval.borrow().as_ref().map(|a| a.id);
        if shown != first.as_ref().map(|p| p.id) {
            let old = self.0.approval.borrow_mut().take();
            if let Some(old) = &old {
                old.clock.stop();
                old.form.close();
            }
            match &first {
                Some(p) => {
                    // Put aside, with everything typed in it.
                    if let Some(d) = &*self.0.dialog.borrow() {
                        d.window().close();
                    }
                    let a = self.approval(p);
                    a.form.window.show(&self.0.window);
                    *self.0.approval.borrow_mut() = Some(a);
                }
                None => {
                    if let Some(d) = &*self.0.dialog.borrow() {
                        d.window().show(&self.0.window);
                    }
                }
            }
        }
        if let (Some(a), Some(p)) = (&mut *self.0.approval.borrow_mut(), &first) {
            a.form.update(self, p.busy);
            match &p.error {
                Some(e) if a.busy && !p.busy => a.form.again(e),
                e => a.form.say(e.as_deref()),
            }
            a.busy = p.busy;
        }
    }

    fn approval(&self, p: &Pending) -> Approval {
        let request = column(
            4.0,
            &[
                &muted("Aplikacija navodi razlog"),
                &strong(&p.reason),
                &gap(4.0),
                &muted("Potpisuje"),
                &strong(&p.cert.subject),
            ],
        );
        let top = column(
            8.0,
            &[
                &strong(format!("{} traži vaš potpis", p.app)).size(19.0),
                &muted("Odobrite samo ako ste ovo upravo sami zatražili."),
                &tinted(PAGE, &request),
            ],
        );
        let id = p.id;
        let form = PinForm::new(
            &p.reader,
            460.0,
            &top,
            primary("Odobri i potpiši", self.act(App::approve)),
            button("Odbij", self.act(move |me| {
                me.0.shared.decline(id);
                me.refresh();
            })),
        );
        let _ = form.window.clone().dismissable(false);
        let (typed, enter) = (self.act(App::show_approval), self.act(App::approve));
        form.pin.on_change(move |_| typed());
        form.pin.on_submit(move |_| enter());

        let asked = p.asked;
        let left = move || format!("Još {} s", APPROVAL_TIME.saturating_sub(asked.elapsed()).as_secs());
        let clock = muted(left()).wrap(false);
        form.row.add(&clock);
        let clock = every(Duration::from_millis(500), move || clock.set_text(left()));
        Approval { id, form, clock, busy: false }
    }

    fn approve(&self) {
        let (id, pin) = match &*self.0.approval.borrow() {
            Some(a) if a.form.ready() => (a.id, a.form.text()),
            _ => return,
        };
        self.0.shared.approve(id, pin);
        self.refresh();
    }
}

/// Reduces a typed address to what browsers send: scheme and host, no path.
pub(super) fn tidy_origin(text: &str) -> Result<Option<String>, ()> {
    let t = text.trim().trim_end_matches('/').to_lowercase();
    if t.is_empty() {
        return Ok(None);
    }
    let host = t.strip_prefix("https://").or_else(|| t.strip_prefix("http://")).ok_or(())?;
    let fine = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c));
    if fine {
        Ok(Some(t))
    } else {
        Err(())
    }
}

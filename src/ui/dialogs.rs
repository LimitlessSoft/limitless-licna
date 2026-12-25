//! Everything that opens on top of a page, and the prompt for a signature.

use super::pages::day;
use super::App;
use crate::state::{Pending, APPROVAL_TIME};
use crate::theme::*;
use bridge_core::card::pin_is_valid;
use bridge_core::crypto::{Algorithm, Hash};
use bridge_core::readers::{self, CardState};
use bridge_core::{practice, CertInfo};
use limitless_ui::prelude::{
    self as ui, every, Align, Button, Container, DialogSize, Label, Loader, Sizing, Stack, TextBox, Timer, Widget,
};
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
}

pub(super) struct NewApp {
    window: ui::Dialog,
    name: TextBox,
    site: TextBox,
    bad_site: Area,
    taken: Area,
    error: (Area, Label),
    main: Button,
}

/// Asks for the PIN: the box itself, what went wrong, and the buttons.
pub(super) struct PinForm {
    window: ui::Dialog,
    reader: String,
    pin: TextBox,
    last_try: Area,
    error: (Area, Label),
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

fn hidden_note(text: &str) -> (Area, Label) {
    let n = note(BAD, BAD_SOFT, text);
    n.0.set_visible(false);
    n
}

/// A text box with its name above it.
fn field(name: &str, b: &TextBox) -> Stack {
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
        let last_try = hidden_note("This is your last try. If this PIN is wrong, the card locks.").0;
        let error = hidden_note("");
        let spinner = Loader::new().size(18.0);
        spinner.set_visible(false);
        main.set_enabled(false);
        let rest = gap(0.0);
        let row = line(&[&main, &other, &spinner, &rest], Some(3));
        for w in [&field("PIN", &pin) as &dyn Widget, &last_try, &error.0, &gap(4.0), &row] {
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
        self.error.0.set_visible(error.is_some());
        if self.error.1.text() != error.unwrap_or_default() {
            self.error.1.set_text(error.unwrap_or_default());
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
                "Invoice desk",
                Zeroizing::new("cb_0123456789abcdef0123456789abcdef0123456789abcdef".into()),
            ),
            _ => {}
        }
    }

    // ---- Dialogs ----

    pub(super) fn ask_pin(&self, reader: &str, work: Work) {
        let (head, text, go) = match &work {
            Work::Check => ("Check your PIN", "A right PIN also gives you back all your tries.".into(), "Check"),
            Work::TrySign(c) => (
                "Try signing",
                format!(
                    "Signs a short test text with your \"{}\" certificate and checks the result. Nothing is sent anywhere.",
                    c.purpose()
                ),
                "Sign test text",
            ),
        };
        let top = column(8.0, &[&subtitle(head), &muted(text)]);
        let form = PinForm::new(
            reader,
            420.0,
            &top,
            primary(go, self.act(App::submit)),
            button("Cancel", self.act(App::close_dialog)),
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
                self.run("PIN is right", move || readers::with_card(&reader, |c| c.verify_pin(&pin)));
            }
            Work::TrySign(cert) => self.run("Test signature worked", move || {
                let digest = Hash::Sha256.digest(b"Licna test");
                let alg = Algorithm::Pkcs1(Hash::Sha256);
                readers::sign_digest(&reader, &cert.der, &pin, alg, &digest).map(|_| ())
            }),
        }
        self.update_dialog();
    }

    pub(super) fn new_app(&self) {
        let name = TextBox::new().width(420.0).placeholder("Invoice desk").max_length(40);
        let site = TextBox::new().width(420.0).placeholder("https://portal.example").max_length(200);
        let bad_site = hidden_note("Use only the start of the address, like https://portal.example").0;
        let taken = hidden_note("There is already an app with this name.").0;
        let error = hidden_note("");
        let main = primary("Create key", self.act(App::create_key));
        let content = column(
            8.0,
            &[
                &subtitle("Connect an app"),
                &muted("You get a key to paste into the app."),
                &field("Name", &name),
                &field("Website address, if it runs in a browser", &site),
                &bad_site,
                &taken,
                &error.0,
                &gap(4.0),
                &line(&[&main, &button("Cancel", self.act(App::close_dialog))], None),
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
                self.0.shared.log("Lična", format!("Connected {name}"), true);
                self.show_key(&name, Zeroizing::new(key));
            }
            Err(e) => {
                if let Some(Dialog::NewApp(n)) = &*self.0.dialog.borrow() {
                    n.error.1.set_text(e.to_string());
                    n.error.0.set_visible(true);
                }
            }
        }
    }

    fn show_key(&self, name: &str, key: Zeroizing<String>) {
        let shown = code(&key);
        let copy = primary("Copy key", self.act(move |me| me.copy(&key, "Key copied")));
        let content = column(
            8.0,
            &[
                &subtitle(&format!("Key for {name}")),
                &muted("Copy it now. It's shown only once. If you lose it, remove the app and connect it again."),
                &shown,
                &gap(4.0),
                &line(&[&copy, &button("Done", self.act(App::close_dialog))], None),
            ],
        );
        self.open(Dialog::Still { window: window(560.0, &content), sticky: true });
    }

    pub(super) fn remove_app(&self, name: &str, key_hash: &str) {
        let (app, hash) = (name.to_owned(), key_hash.to_owned());
        let remove = danger(
            "Remove app",
            self.act(move |me| {
                me.0.shared.change(|s| {
                    s.apps.retain(|a| a.key_hash != hash);
                    s.log("Lična", format!("Removed {app}"), true);
                });
                me.close_dialog();
            }),
        );
        let content = column(
            8.0,
            &[
                &subtitle(&format!("Remove {name}?")),
                &muted("Its key stops working right away."),
                &gap(4.0),
                &line(&[&remove, &button("Keep it", self.act(App::close_dialog))], None),
            ],
        );
        self.open(Dialog::Still { window: window(420.0, &content), sticky: false });
    }

    pub(super) fn details(&self, c: &CertInfo) {
        let content = column(8.0, &[&subtitle(c.purpose()), &gap(0.0)]);
        let key =
            if c.key_fid.is_some() { format!("RSA, {} bits", c.key_bits) } else { "None on this card".to_string() };
        for (k, v) in [
            ("Name", c.subject_full.clone()),
            ("Issued by", c.issuer.clone()),
            ("Valid", format!("{} to {}", day(c.not_before), day(c.not_after))),
            ("Private key", key),
            ("Serial number", c.serial.clone()),
            ("Fingerprint", c.fingerprint.clone()),
            ("Id for apps", c.id.clone()),
        ] {
            let name = Area::new().wide(120.0).with(&muted(k));
            content.add(&line(&[&name, &label(v).selectable(true)], Some(1)).content_align(Align::Start));
        }
        content.add(&gap(4.0));
        let (cert, id) = (c.clone(), c.id.clone());
        content.add(&line(
            &[
                &primary("Save certificate…", self.act(move |me| me.save(&cert))),
                &button("Copy id", self.act(move |me| me.copy(&id, "Copied"))),
                &button("Close", self.act(App::close_dialog)),
            ],
            None,
        ));
        self.open(Dialog::Still { window: window(560.0, &content), sticky: false });
    }

    fn save(&self, c: &CertInfo) {
        let pick = rfd::FileDialog::new().set_file_name(format!("{}.pem", c.subject)).save_file();
        if let Some(path) = pick {
            match std::fs::write(&path, c.pem()) {
                Ok(()) => self.0.shared.toast("Certificate saved", true),
                Err(e) => self.0.shared.toast(format!("Couldn't save: {e}"), false),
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
                &muted("What the app says it's for"),
                &strong(&p.reason),
                &gap(4.0),
                &muted("Signed as"),
                &strong(&p.cert.subject),
            ],
        );
        let top = column(
            8.0,
            &[
                &strong(format!("{} wants your signature", p.app)).size(19.0),
                &muted("Only approve this if you asked for it just now."),
                &Area::new().fill(PAGE).radius(8.0).padding(14.0, 14.0).wide(f32::INFINITY).with(&request),
            ],
        );
        let id = p.id;
        let form = PinForm::new(
            &p.reader,
            460.0,
            &top,
            primary("Approve and sign", self.act(App::approve)),
            button("Decline", self.act(move |me| {
                me.0.shared.decline(id);
                me.refresh();
            })),
        );
        let _ = form.window.clone().dismissable(false);
        let (typed, enter) = (self.act(App::show_approval), self.act(App::approve));
        form.pin.on_change(move |_| typed());
        form.pin.on_submit(move |_| enter());

        let asked = p.asked;
        let left = move || format!("{} s left", APPROVAL_TIME.saturating_sub(asked.elapsed()).as_secs());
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

//! The four pages: My card, Connected apps, Browsers and Activity.

use super::dialogs::Work;
use super::{App, Page};
use crate::api;
use crate::browsers::{self, Browser, State};
use crate::service::{Computer, Fix};
use crate::state::Server;
use crate::theme::*;
use bridge_core::cert::Validity;
use bridge_core::readers::{CardState, CardView, Reader};
use bridge_core::store::{Activity, AppKey};
use bridge_core::{store, CertInfo, Error};
use limitless_ui::prelude::{Align, Container, Loader, Stack, Widget};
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
    Activity(Vec<Activity>),
}

fn spinner(text: &str) -> Stack {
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
                View::Browsers { ready: module.exists(), can_prepare: module_source().is_some(), module, found, fixing }
            }
            Page::Activity => View::Activity(g.settings.activity.clone()),
        }
    }

    pub(super) fn page(&self, view: &View) -> Stack {
        match view {
            View::Looking => self.cards(&[&spinner("Looking for card readers…")]),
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
                    "Let programs delete from cards",
                    "Off keeps keys and certificates safe. A deleted key can't be brought back.",
                    toggle,
                )]).0);
                page
            }
            View::Apps { apps, enabled, port, failed } => self.apps(apps, *enabled, *port, failed.as_deref()),
            View::Browsers { module, ready, can_prepare, found, fixing } => {
                self.browsers(module, *ready, *can_prepare, found, *fixing)
            }
            View::Activity(list) => self.activity(list),
        }
    }

    fn on_switch(&self, f: impl Fn(&App, bool) + 'static) -> impl Fn(bool) + 'static {
        let me = std::rc::Rc::downgrade(&self.0);
        move |on| {
            if let Some(me) = me.upgrade() {
                f(&App(me), on);
            }
        }
    }

    // ---- My card ----

    fn cards(&self, first: &[&dyn Widget]) -> Stack {
        let page = column(14.0, &[&title("My card", "See what's on your ID card and check its PIN.")]);
        first.iter().for_each(|w| page.add(*w));
        page
    }

    fn no_reader(&self, problem: Option<Error>, computer: Computer, fixing: bool) -> Area {
        let (head, text, fix) = no_reader_text(problem, computer);
        let (area, inside) = paper(&[&subtitle(head), &muted(text)]);
        if let Some(fix) = fix {
            let go = primary(fix.button(), self.act(move |me| {
                fix.start(&me.0.shared);
                me.refresh();
            }));
            go.set_enabled(!fixing);
            let row = line(&[&go], None);
            if fixing {
                let wait = spinner("Working on it. Look for the password window.");
                row.add(&wait);
                row.set_grow(&wait, 1.0);
            }
            inside.add(&gap(4.0));
            inside.add(&row);
        }
        area
    }

    fn reader(&self, r: &Reader) -> Area {
        match &r.card {
            CardState::Empty => {
                paper(&[&subtitle(&r.name), &muted("No card inside. Put your ID card in the reader, chip first.")]).0
            }
            CardState::Problem(e) => paper(&[&subtitle(&r.name), &note(WARN, WARN_SOFT, &e.to_string()).0]).0,
            CardState::Ready(v) => self.card(r, v),
        }
    }

    fn card(&self, r: &Reader, v: &CardView) -> Area {
        let locked = v.tries_left == Some(0);
        let who = v.certs.first().map_or("Card without certificates", |c| c.subject.as_str());
        let tries = match v.tries_left {
            Some(0) => chip("PIN locked", BAD, BAD_SOFT),
            Some(1) => chip("1 PIN try left", BAD, BAD_SOFT),
            Some(n) => chip(&format!("{n} PIN tries left"), ACCENT, ACCENT_SOFT),
            None => chip("PIN tries unknown", MUTED, QUIET),
        };
        let reader = r.name.clone();
        let check = primary("Check PIN", self.act(move |me| me.ask_pin(&reader, Work::Check)));
        check.set_enabled(!locked);
        let about =
            column(8.0, &[&subtitle("ID card"), &muted(format!("In {}", r.name)), &tries, &gap(4.0), &check]);
        let top = line(&[&CardPicture::new(who), &about], Some(1)).spacing(22.0).content_align(Align::Start);
        let (area, inside) = paper(&[&top]);
        if locked {
            let text = "This card's PIN is locked. Ask the office that issued the card to unlock it.";
            inside.add(&note(BAD, BAD_SOFT, text).0);
        }
        for c in &v.certs {
            inside.add(&rule().margin(4.0));
            inside.add(&self.cert_row(r, c, locked));
        }
        area
    }

    fn cert_row(&self, r: &Reader, c: &CertInfo, locked: bool) -> Stack {
        let valid = match c.validity() {
            Validity::Expired => chip("Expired", BAD, BAD_SOFT),
            Validity::NotYet => chip("Not valid yet", WARN, WARN_SOFT),
            Validity::Valid { days_left } if days_left < 60 => {
                chip(&format!("{days_left} days left"), WARN, WARN_SOFT)
            }
            Validity::Valid { .. } => chip(&format!("Valid until {}", day(c.not_after)), ACCENT, ACCENT_SOFT),
        };
        let (reader, cert) = (r.name.clone(), Box::new(c.clone()));
        let sign = button("Try signing", self.act(move |me| me.ask_pin(&reader, Work::TrySign(cert.clone()))));
        sign.set_enabled(c.key_fid.is_some() && !locked);
        let cert = c.clone();
        let details = button("Details", self.act(move |me| me.details(&cert)));
        line(&[&two_lines(c.purpose(), &format!("Issued by {}", c.issuer)), &valid, &sign, &details], Some(0))
    }

    // ---- Connected apps ----

    fn apps(&self, apps: &[AppKey], enabled: bool, port: Option<u16>, failed: Option<&str>) -> Stack {
        let state = match (port, failed) {
            (Some(p), _) => format!("On at http://127.0.0.1:{p}. Only this computer can reach it."),
            (_, Some(e)) => format!("Couldn't start: {e}"),
            _ => "Off. No app can reach the card through this connection.".into(),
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

        let connect = primary("Connect an app", self.act(App::new_app));
        let (with_key, inside) = paper(&[&line(&[&subtitle("Apps with a key"), &connect], Some(0))]);
        if apps.is_empty() {
            let text = "None yet. Each app gets its own key, so you can cut one off without touching the others.";
            inside.add(&muted(text));
        }
        for a in apps {
            let (name, hash) = (a.name.clone(), a.key_hash.clone());
            let remove = button("Remove", self.act(move |me| me.remove_app(&name, &hash)));
            let used = a.last_used.map_or("never used".into(), |t| format!("last used {}", moment(t)));
            let place = a.origin.as_deref().unwrap_or("Program on this computer");
            inside.add(&rule().margin(4.0));
            inside.add(&line(&[&two_lines(&a.name, &format!("{place}, {used}")), &remove], Some(0)));
        }

        let (writers, inside) = paper(&[
            &subtitle("For whoever writes the app"),
            &muted("Send the key as \"Authorization: Bearer …\". Everything goes in and out as JSON."),
        ]);
        for (call, what) in [
            ("GET /v1/status", "Is Lična running? Needs no key."),
            ("GET /v1/readers", "Readers, and whether a card is inside."),
            ("GET /v1/certificates", "Certificates on the card, each with an id."),
            ("POST /v1/sign", "certificate_id, data or digest, algorithm, reason."),
            ("POST /v1/verify", "Checks a signature against a certificate."),
        ] {
            let call = Area::new().wide(170.0).with(&label(call).size(14.0));
            inside.add(&line(&[&call, &muted(what)], Some(1)));
        }
        let example = format!(
            "curl http://127.0.0.1:{}/v1/sign -H \"Authorization: Bearer YOUR_KEY\" \\\n  -d '{{\"certificate_id\":\"ID\",\"algorithm\":\"RS256\",\"data\":\"aGVsbG8=\",\"reason\":\"Test\"}}'",
            port.unwrap_or(8732)
        );
        inside.add(&code(&example));
        inside.add(&button("Copy example", self.act(move |me| me.copy(&example, "Copied"))));

        let under = "Let your own programs and websites use the card. You approve every signature with your PIN.";
        let connection = paper(&[&switch(enabled, "App connection", &state, toggle)]).0;
        column(14.0, &[&title("Connected apps", under), &connection, &with_key, &writers])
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
        let page = column(14.0, &[&title("Browsers", "Sign in to websites with your card.")]);
        if !can_prepare && !ready {
            let text = "The module file is missing. It normally sits next to the Lična program.";
            page.add(&note(WARN, WARN_SOFT, text).0);
            return page;
        }
        for (b, state) in found {
            page.add(&self.browser(b, *state, module, fixing));
        }
        let by_button = !found.is_empty();
        if by_button {
            page.add(&muted("Browsers installed as a Flatpak or Snap can't use the card yet."));
        }
        let head = if by_button { "Other programs" } else { "Step 1: Prepare the security module" };
        let (area, inside) = paper(&[&subtitle(head)]);
        let install = |text| {
            let to = module.to_owned();
            button(text, self.act(move |me| me.install(&to)))
        };
        if ready {
            if by_button {
                inside.add(&muted("Give a program that supports PKCS#11 modules this location:"));
            }
            let place = module.display().to_string();
            inside.add(&code(&place));
            let row = line(&[&button("Copy its location", self.act(move |me| me.copy(&place, "Copied")))], None);
            if can_prepare {
                row.add(&install("Prepare again"));
            }
            inside.add(&row);
        } else {
            inside.add(&muted("This puts the small file that programs load in a place that won't move."));
            inside.add(&install("Prepare module"));
        }
        page.add(&area);
        if !by_button {
            page.add(&by_hand());
        }
        page
    }

    fn browser(&self, b: &Browser, state: State, module: &Path, fixing: bool) -> Area {
        let (area, inside) = paper(&[&subtitle(b.name)]);
        if b.shared() {
            let text = "Chrome, Chromium, Edge, Brave and Vivaldi share this. It also covers ones you install later.";
            inside.add(&muted(text));
        }
        let change = |add| {
            let (b, module) = (b.clone(), module.to_owned());
            self.act(move |me| me.change_browser(&b, &module, add))
        };
        if state == State::Set {
            inside.add(&chip("Set up", ACCENT, ACCENT_SOFT));
            inside.add(&muted("Open a website that asks for your card. The browser asks for the PIN by itself."));
            // The change itself is refused while the browser is open.
            let remove = button(&format!("Remove from {}", b.short()), change(false));
            remove.set_enabled(!fixing);
            inside.add(&remove);
            return area;
        }
        if state == State::Open {
            let text = format!("{} is open. Close all its windows first, then use the button.", b.short());
            inside.add(&note(WARN, WARN_SOFT, &text).0);
        }
        let add = primary(&format!("Set up {}", b.short()), change(true));
        add.set_enabled(state == State::NotSet && !fixing);
        inside.add(&add);
        area
    }

    fn change_browser(&self, b: &Browser, module: &Path, add: bool) {
        self.0.shared.lock().fixing = true;
        let (me, b, module) = (self.0.shared.clone(), b.clone(), module.to_owned());
        std::thread::spawn(move || {
            let r = if add { put_module(&module).and_then(|()| b.set_up(&module)) } else { b.remove(&module) };
            me.lock().fixing = false;
            match r {
                Ok(()) if add => me.toast(format!("{} is set up. You can open it now", b.short()), true),
                Ok(()) => me.toast(format!("Removed from {}", b.short()), true),
                Err(e) => me.toast(e, false),
            }
        });
        self.refresh();
    }

    fn install(&self, to: &Path) {
        match put_module(to) {
            Ok(()) => self.0.shared.toast("The module is ready", true),
            Err(e) => self.0.shared.toast(e, false),
        }
    }

    // ---- Activity ----

    fn activity(&self, list: &[Activity]) -> Stack {
        let under = "What the card was used for here and by connected apps. Browsers aren't listed.";
        let (area, inside) = paper(&[]);
        if list.is_empty() {
            inside.add(&muted("Nothing yet. Signatures, PIN checks and declined requests show up here."));
        }
        for (i, a) in list.iter().enumerate() {
            if i > 0 {
                inside.add(&rule().margin(4.0));
            }
            let done =
                if a.ok { chip("Done", ACCENT, ACCENT_SOFT) } else { chip("Not done", BAD, BAD_SOFT) };
            inside.add(&line(&[&two_lines(&a.what, &a.who), &muted(moment(a.time)).wrap(false), &done], Some(0)));
        }
        let page = column(14.0, &[&title("Activity", under), &area]);
        if !list.is_empty() {
            let clear = self.act(|me| me.0.shared.change(|s| s.activity.clear()));
            page.add(&button("Clear activity", clear));
        }
        page
    }
}

/// What to say when there is no real reader, and the button that helps.
fn no_reader_text(problem: Option<Error>, pc: Computer) -> (&'static str, String, Option<Fix>) {
    match problem {
        Some(Error::ServiceUnavailable) if pc.can_turn_on => (
            "Card readers are switched off on this computer",
            "Turn them on to use a real card. Your computer asks for your password, and they stay on after a restart.".into(),
            Some(Fix::TurnOn),
        ),
        Some(Error::ServiceUnavailable) if cfg!(target_os = "linux") => (
            "Card readers are switched off on this computer",
            "To use a real card, turn on the system service called \"pcscd\". The reader then shows up here by itself.".into(),
            None,
        ),
        None if pc.driver_missing && pc.can_add_driver => (
            "One more step for USB card readers",
            "This computer can't talk to USB card readers yet. The button installs the free \"ccid\" package. Your computer asks for your password.".into(),
            Some(Fix::AddDriver),
        ),
        None if pc.driver_missing => (
            "One more step for USB card readers",
            "This computer can't talk to USB card readers yet. Install the package called \"ccid\" (\"libccid\" on some systems).".into(),
            None,
        ),
        Some(Error::ServiceUnavailable) | None => (
            "No card reader found",
            "Plug in a USB card reader and put your ID card in it. It shows up here by itself.".into(),
            None,
        ),
        Some(e) => ("Card readers can't be reached", e.to_string(), None),
    }
}

fn stamp(t: i64, format: &str) -> String {
    chrono::DateTime::from_timestamp(t, 0)
        .map(|d| d.with_timezone(&chrono::Local).format(format).to_string())
        .unwrap_or_default()
}

pub(super) fn day(t: i64) -> String {
    stamp(t, "%-d %b %Y")
}

fn moment(t: i64) -> String {
    stamp(t, "%-d %b, %H:%M")
}

fn by_hand() -> Area {
    let (area, inside) = paper(&[&subtitle("Step 2: Tell Firefox about it")]);
    for (n, step) in [
        "Open Settings, then Privacy & Security.",
        "Near the bottom, under Certificates, choose Security Devices.",
        "Choose Load. Type Licna as the name and paste the location from step 1.",
        "Open a website that asks for your card. Firefox asks for the PIN by itself.",
    ]
    .iter()
    .enumerate()
    {
        let number = strong(format!("{}.", n + 1)).color(ACCENT);
        inside.add(&line(&[&number, &label(*step)], Some(1)).content_align(Align::Start));
    }
    area
}

/// After an update: programs that already load the module get the new one, and
/// the practice card earlier versions made is cleared away.
pub fn tidy_up() {
    std::thread::spawn(|| {
        let module = store::folder().join(module_name());
        if let (Ok(old), Some(Ok(new))) = (std::fs::read(&module), module_source().map(std::fs::read)) {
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
    let Some(from) = module_source() else {
        return if to.exists() { Ok(()) } else { Err("The module file is missing".into()) };
    };
    // Swap the file in whole: a browser may have the old one open.
    let tmp = to.with_extension("new");
    std::fs::create_dir_all(store::folder())
        .and_then(|_| std::fs::copy(from, &tmp))
        .and_then(|_| std::fs::rename(&tmp, to))
        .map_err(|e| format!("Couldn't prepare the module: {e}"))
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

fn module_source() -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?.with_file_name(module_name());
    p.exists().then_some(p)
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

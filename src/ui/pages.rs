//! The four pages: My card, Connected apps, Browsers and Activity.

use super::dialogs::Dialog;
use super::{App, Pin};
use crate::api;
use crate::firefox::{self, Firefox};
use crate::service::{Computer, Fix};
use crate::state::{Server, Shared};
use crate::theme::*;
use bridge_core::cert::Validity;
use bridge_core::readers::{CardState, CardView, Reader};
use bridge_core::{store, CertInfo, Error};
use eframe::egui::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;

impl App {
    // ---- My card ----

    pub(super) fn cards(&mut self, ui: &mut Ui) {
        title(ui, "My card", "See what's on your ID card and look after its PIN.");
        let (list, problem, scanned, deleting_on) = {
            let g = self.shared.lock();
            (g.readers.clone(), g.problem.clone(), g.scanned, g.settings.allow_deleting)
        };
        if !scanned {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Looking for card readers…");
            });
            return;
        }
        if list.is_empty() {
            no_reader(ui, &self.shared, problem);
            ui.add_space(6.0);
        }
        for r in &list {
            self.reader(ui, r);
            ui.add_space(6.0);
        }
        paper(ui, |ui| {
            ui.horizontal(|ui| {
                if switch(ui, deleting_on, "Deleting from cards") {
                    self.shared.change(|s| s.allow_deleting = !deleting_on);
                }
                ui.vertical(|ui| {
                    ui.label(RichText::new("Let programs delete from cards").strong());
                    muted(ui, "Off keeps keys and certificates safe. A deleted key can't be brought back.");
                });
            });
        });
    }

    fn reader(&mut self, ui: &mut Ui, r: &Reader) {
        paper(ui, |ui| match &r.card {
            CardState::Empty => {
                subtitle(ui, &r.name);
                muted(ui, "No card inside. Put your ID card in the reader, chip first.");
            }
            CardState::Problem(e) => {
                subtitle(ui, &r.name);
                note(ui, WARN, WARN_SOFT, &e.to_string());
            }
            CardState::Ready(v) => self.card(ui, r, v),
        });
    }

    fn card(&mut self, ui: &mut Ui, r: &Reader, v: &CardView) {
        let locked = v.tries_left == Some(0);
        let who = v.certs.first().map_or("Card without certificates", |c| c.subject.as_str());
        ui.horizontal_top(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(236.0, 148.0), Sense::hover());
            card_picture(ui.painter(), rect, who);
            ui.add_space(12.0);
            ui.vertical(|ui| {
                subtitle(ui, "ID card");
                muted(ui, format!("In {}", r.name));
                ui.horizontal(|ui| match v.tries_left {
                    Some(0) => chip(ui, "PIN locked", BAD, BAD_SOFT),
                    Some(1) => chip(ui, "1 PIN try left", BAD, BAD_SOFT),
                    Some(n) => chip(ui, &format!("{n} PIN tries left"), ACCENT, ACCENT_SOFT),
                    None => chip(ui, "PIN tries unknown", MUTED, QUIET),
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if primary(ui, !locked, "Change PIN").clicked() {
                        self.open(Dialog::change_pin(&r.name));
                    }
                    if ui.add_enabled(!locked, Button::new("Check PIN")).clicked() {
                        self.open(Dialog::CheckPin { reader: r.name.clone(), pin: Pin::default() });
                    }
                });
            });
        });
        if locked {
            ui.add_space(4.0);
            note(ui, BAD, BAD_SOFT, "This card's PIN is locked. Ask the office that issued the card to unlock it.");
        }
        for c in &v.certs {
            ui.separator();
            self.cert_row(ui, r, c, locked);
        }
    }

    fn cert_row(&mut self, ui: &mut Ui, r: &Reader, c: &CertInfo, locked: bool) {
        row(ui, |ui| {
            ui.push_id(&c.id, |ui| {
                if ui.button("Details").clicked() {
                    self.open(Dialog::Details { cert: Box::new(c.clone()) });
                }
                let can = c.key_fid.is_some() && !locked;
                if ui.add_enabled(can, Button::new("Try signing")).clicked() {
                    self.open(Dialog::TrySign {
                        reader: r.name.clone(),
                        cert: Box::new(c.clone()),
                        pin: Pin::default(),
                    });
                }
            });
            match c.validity() {
                Validity::Expired => chip(ui, "Expired", BAD, BAD_SOFT),
                Validity::NotYet => chip(ui, "Not valid yet", WARN, WARN_SOFT),
                Validity::Valid { days_left } if days_left < 60 => {
                    chip(ui, &format!("{days_left} days left"), WARN, WARN_SOFT)
                }
                Validity::Valid { .. } => {
                    chip(ui, &format!("Valid until {}", day(c.not_after)), ACCENT, ACCENT_SOFT)
                }
            }
            two_lines(ui, c.purpose(), &format!("Issued by {}", c.issuer));
        });
    }

    // ---- Connected apps ----

    pub(super) fn apps(&mut self, ui: &mut Ui) {
        title(
            ui,
            "Connected apps",
            "Let your own programs and websites use the card. You approve every signature with your PIN.",
        );
        let (apps, enabled, port, failed) = {
            let g = self.shared.lock();
            let (port, failed) = match &g.server {
                Server::On(p) => (Some(*p), None),
                Server::Failed(e) => (None, Some(e.clone())),
                Server::Off => (None, None),
            };
            (g.settings.apps.clone(), g.settings.api_enabled, port, failed)
        };
        paper(ui, |ui| {
            ui.horizontal(|ui| {
                if switch(ui, enabled, "App connection") {
                    self.shared.change(|s| s.api_enabled = !enabled);
                    if enabled {
                        api::stop(&self.shared);
                    } else {
                        api::start(&self.shared);
                    }
                }
                ui.vertical(|ui| {
                    ui.label(RichText::new("App connection").strong());
                    let text = match (port, failed) {
                        (Some(p), _) => format!("On at http://127.0.0.1:{p}. Only this computer can reach it."),
                        (_, Some(e)) => format!("Couldn't start: {e}"),
                        _ => "Off. No app can reach the card through this connection.".into(),
                    };
                    muted(ui, text);
                });
            });
        });
        ui.add_space(6.0);
        paper(ui, |ui| {
            ui.horizontal(|ui| {
                subtitle(ui, "Apps with a key");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if primary(ui, true, "Connect an app").clicked() {
                        self.open(Dialog::NewApp { name: String::new(), site: String::new() });
                    }
                });
            });
            if apps.is_empty() {
                muted(ui, "None yet. Each app gets its own key, so you can cut one off without touching the others.");
            }
            for a in &apps {
                ui.separator();
                row(ui, |ui| {
                    if ui.push_id(&a.key_hash, |ui| ui.button("Remove")).inner.clicked() {
                        self.open(Dialog::RemoveApp { name: a.name.clone(), key_hash: a.key_hash.clone() });
                    }
                    let used = a.last_used.map_or("never used".into(), |t| format!("last used {}", moment(t)));
                    let place = a.origin.as_deref().unwrap_or("Program on this computer");
                    two_lines(ui, &a.name, &format!("{place}, {used}"));
                });
            }
        });
        ui.add_space(6.0);
        paper(ui, |ui| {
            subtitle(ui, "For whoever writes the app");
            muted(ui, "Send the key as \"Authorization: Bearer …\". Everything goes in and out as JSON.");
            Grid::new("calls").num_columns(2).spacing([18.0, 2.0]).min_row_height(24.0).show(ui, |ui| {
                for (call, what) in [
                    ("GET /v1/status", "Is Lična running? Needs no key."),
                    ("GET /v1/readers", "Readers, and whether a card is inside."),
                    ("GET /v1/certificates", "Certificates on the card, each with an id."),
                    ("POST /v1/sign", "certificate_id, data or digest, algorithm, reason."),
                    ("POST /v1/verify", "Checks a signature against a certificate."),
                ] {
                    ui.label(RichText::new(call).monospace());
                    muted(ui, what);
                    ui.end_row();
                }
            });
            let example = format!(
                "curl http://127.0.0.1:{}/v1/sign -H \"Authorization: Bearer YOUR_KEY\" \\\n  -d '{{\"certificate_id\":\"ID\",\"algorithm\":\"RS256\",\"data\":\"aGVsbG8=\",\"reason\":\"Test\"}}'",
                port.unwrap_or(8732)
            );
            code(ui, &example);
            if ui.button("Copy example").clicked() {
                ui.ctx().copy_text(example);
                self.shared.toast("Copied", true);
            }
        });
    }

    // ---- Browsers ----

    pub(super) fn browsers(&mut self, ui: &mut Ui) {
        title(
            ui,
            "Browsers",
            "Sign in to websites with your card, from Firefox or any program that supports PKCS#11 modules.",
        );
        let installed = store::folder().join(module_name());
        let source = module_source();
        let profiles = firefox::profiles();
        let state = firefox::look(&profiles, &installed);
        if state != Firefox::NotFound {
            self.firefox(ui, state, profiles, &installed, source.is_some());
            ui.add_space(6.0);
        }
        paper(ui, |ui| {
            subtitle(ui, if state == Firefox::NotFound { "Step 1: Prepare the security module" } else { "Other programs" });
            if installed.exists() {
                if state != Firefox::NotFound {
                    muted(ui, "Give a program that supports PKCS#11 modules this location:");
                }
                code(ui, &installed.display().to_string());
                ui.horizontal(|ui| {
                    if ui.button("Copy its location").clicked() {
                        ui.ctx().copy_text(installed.display().to_string());
                        self.shared.toast("Copied", true);
                    }
                    if source.is_some() && ui.button("Prepare again").clicked() {
                        self.install(&installed);
                    }
                });
            } else if source.is_some() {
                muted(ui, "This puts the small file that browsers load in a place that won't move.");
                if ui.button("Prepare module").clicked() {
                    self.install(&installed);
                }
            } else {
                note(ui, WARN, WARN_SOFT, "The module file is missing. It normally sits next to the Lična program.");
            }
        });
        if state == Firefox::NotFound {
            ui.add_space(6.0);
            by_hand(ui);
        }
    }

    fn firefox(&mut self, ui: &mut Ui, state: Firefox, profiles: Vec<PathBuf>, module: &Path, have_source: bool) {
        let fixing = self.shared.lock().fixing;
        let mut change = None;
        paper(ui, |ui| {
            subtitle(ui, "Firefox");
            match state {
                Firefox::Set => {
                    ui.horizontal(|ui| chip(ui, "Set up", ACCENT, ACCENT_SOFT));
                    muted(ui, "Open a website that asks for your card. Firefox asks for the PIN by itself.");
                    // The program itself refuses while Firefox is open.
                    if ui.add_enabled(!fixing, Button::new("Remove from Firefox")).clicked() {
                        change = Some(false);
                    }
                }
                _ if !have_source && !module.exists() => {
                    note(ui, WARN, WARN_SOFT, "The module file is missing. It normally sits next to the Lična program.");
                }
                _ => {
                    muted(ui, "Lets Firefox use your card on websites. You can undo it here at any time.");
                    if state == Firefox::Open {
                        note(ui, WARN, WARN_SOFT, "Firefox is open. Close all its windows first, then use the button.");
                    }
                    if primary(ui, state == Firefox::NotSet && !fixing, "Set up Firefox").clicked() {
                        change = Some(true);
                    }
                }
            }
        });
        let Some(add) = change else { return };
        self.shared.lock().fixing = true;
        let (me, module) = (self.shared.clone(), module.to_owned());
        std::thread::spawn(move || {
            let r = if add {
                put_module(&module).and_then(|()| firefox::set_up(&profiles, &module))
            } else {
                firefox::remove(&profiles, &module)
            };
            me.lock().fixing = false;
            match r {
                Ok(()) if add => me.toast("Firefox is set up. You can open it now", true),
                Ok(()) => me.toast("Removed from Firefox", true),
                Err(e) => me.toast(e, false),
            }
        });
    }

    fn install(&mut self, to: &Path) {
        match put_module(to) {
            Ok(()) => self.shared.toast("The module is ready", true),
            Err(e) => self.shared.toast(e, false),
        }
    }

    // ---- Activity ----

    pub(super) fn activity(&mut self, ui: &mut Ui) {
        title(ui, "Activity", "What the card was used for here and by connected apps. Browsers aren't listed.");
        let list = self.shared.lock().settings.activity.clone();
        paper(ui, |ui| {
            if list.is_empty() {
                muted(ui, "Nothing yet. Signatures, PIN changes and declined requests show up here.");
            }
            for (i, a) in list.iter().enumerate() {
                if i > 0 {
                    ui.separator();
                }
                row(ui, |ui| {
                    if a.ok {
                        chip(ui, "Done", ACCENT, ACCENT_SOFT);
                    } else {
                        chip(ui, "Not done", BAD, BAD_SOFT);
                    }
                    muted(ui, moment(a.time));
                    two_lines(ui, &a.what, &a.who);
                });
            }
        });
        if !list.is_empty() {
            ui.add_space(6.0);
            if ui.button("Clear activity").clicked() {
                self.shared.change(|s| s.activity.clear());
            }
        }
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

fn no_reader(ui: &mut Ui, shared: &Arc<Shared>, problem: Option<Error>) {
    let (head, text, fix) = no_reader_text(problem, Computer::look());
    let fixing = shared.lock().fixing;
    paper(ui, |ui| {
        subtitle(ui, head);
        muted(ui, text);
        let Some(fix) = fix else { return };
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if primary(ui, !fixing, fix.button()).clicked() {
                fix.start(shared);
            }
            if fixing {
                ui.spinner();
                muted(ui, "Working on it. Look for the password window.");
            }
        });
    });
}

/// A list row: controls from the right edge inward, text in what's left.
fn row(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    let size = vec2(ui.available_width(), 46.0);
    ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), add);
}

fn two_lines(ui: &mut Ui, top: &str, under: &str) {
    ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        // Both lines together sit in the middle of the row.
        ui.add_space(((ui.available_height() - 38.0) / 2.0).max(0.0));
        ui.add(Label::new(RichText::new(top).strong()).truncate());
        ui.add(Label::new(RichText::new(under).color(MUTED).size(13.5)).truncate());
    });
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

fn by_hand(ui: &mut Ui) {
    paper(ui, |ui| {
        subtitle(ui, "Step 2: Tell Firefox about it");
        for (n, step) in [
            "Open Settings, then Privacy & Security.",
            "Near the bottom, under Certificates, choose Security Devices.",
            "Choose Load. Type Licna as the name and paste the location from step 1.",
            "Open a website that asks for your card. Firefox asks for the PIN by itself.",
        ]
        .iter()
        .enumerate()
        {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{}.", n + 1)).color(ACCENT).strong());
                ui.label(*step);
            });
        }
    });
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

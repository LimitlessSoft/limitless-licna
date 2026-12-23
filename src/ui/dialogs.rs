//! Everything that opens on top of a page.

use super::pages::day;
use super::{App, Pin};
use crate::theme::*;
use bridge_core::card::pin_is_valid;
use bridge_core::crypto::{Algorithm, Hash};
use bridge_core::readers::{self, CardState};
use bridge_core::{practice, CertInfo};
use eframe::egui::*;
use zeroize::Zeroizing;

pub(super) enum Dialog {
    CheckPin { reader: String, pin: Pin },
    ChangePin { reader: String, old: Pin, new: Pin, again: Pin },
    TrySign { reader: String, cert: Box<CertInfo>, pin: Pin },
    Details { cert: Box<CertInfo> },
    NewApp { name: String, site: String },
    ShowKey { name: String, key: Zeroizing<String> },
    RemoveApp { name: String, key_hash: String },
}

impl Dialog {
    pub fn change_pin(reader: &str) -> Self {
        Dialog::ChangePin {
            reader: reader.to_owned(),
            old: Pin::default(),
            new: Pin::default(),
            again: Pin::default(),
        }
    }

    pub fn for_picture(show: &str, cert: Option<CertInfo>) -> Option<Self> {
        match (show, cert) {
            ("pin", _) => Some(Self::change_pin(practice::READER)),
            ("details", Some(c)) => Some(Dialog::Details { cert: Box::new(c) }),
            ("new-app", _) => Some(Dialog::NewApp { name: String::new(), site: String::new() }),
            ("key", _) => Some(Dialog::ShowKey {
                name: "Invoice desk".into(),
                key: Zeroizing::new("cb_0123456789abcdef0123456789abcdef0123456789abcdef".into()),
            }),
            _ => None,
        }
    }

    /// Empties the PIN the card just refused.
    pub fn clear_pin(&mut self) {
        match self {
            Dialog::CheckPin { pin, .. } | Dialog::TrySign { pin, .. } => pin.clear(),
            Dialog::ChangePin { old, .. } => old.clear(),
            _ => {}
        }
    }
}

impl App {
    pub(super) fn dialogs(&mut self, ctx: &Context) {
        let Some(mut d) = self.dialog.take() else { return };
        let busy = self.job.is_some();
        let fresh = std::mem::take(&mut self.fresh);
        let mut close = false;
        let mut next = None;
        let response = modal("dialog").show(ctx, |ui| {
            let wide = matches!(d, Dialog::Details { .. } | Dialog::ShowKey { .. });
            ui.set_width(if wide { 560.0 } else { 420.0 });
            match &mut d {
                Dialog::CheckPin { reader, pin } => {
                    subtitle(ui, "Check your PIN");
                    muted(ui, "A right PIN also gives you back all your tries.");
                    let go = pin_field(ui, "PIN", pin, fresh, !busy);
                    self.last_try(ui, reader);
                    self.show_error(ui);
                    let ok = pin_is_valid(pin) && !busy;
                    if buttons(ui, ok, busy, "Check", &mut close) || (go && ok) {
                        let (reader, pin) = (reader.clone(), pin.clone());
                        self.run("PIN is right", move || {
                            readers::with_card(&reader, |c| c.verify_pin(&pin))
                        });
                    }
                }
                Dialog::ChangePin { reader, old, new, again } => {
                    subtitle(ui, "Change your PIN");
                    muted(ui, "Use 4 to 8 digits. Leave the card in the reader until this is done.");
                    pin_field(ui, "Current PIN", old, fresh, !busy);
                    pin_field(ui, "New PIN", new, false, !busy);
                    let go = pin_field(ui, "New PIN again", again, false, !busy);
                    let same = **new == **again;
                    if !same && !again.is_empty() && again.len() >= new.len() {
                        note(ui, BAD, BAD_SOFT, "The two new PINs are different.");
                    }
                    self.last_try(ui, reader);
                    self.show_error(ui);
                    let ok = pin_is_valid(old) && pin_is_valid(new) && same && !busy;
                    if buttons(ui, ok, busy, "Save new PIN", &mut close) || (go && ok) {
                        let (reader, old, new) = (reader.clone(), old.clone(), new.clone());
                        self.run("PIN changed", move || {
                            readers::with_card(&reader, |c| c.change_pin(&old, &new))
                        });
                    }
                }
                Dialog::TrySign { reader, cert, pin } => {
                    subtitle(ui, "Try signing");
                    muted(
                        ui,
                        format!(
                            "Signs a short test text with your \"{}\" certificate and checks the result. Nothing is sent anywhere.",
                            cert.purpose()
                        ),
                    );
                    let go = pin_field(ui, "PIN", pin, fresh, !busy);
                    self.last_try(ui, reader);
                    self.show_error(ui);
                    let ok = pin_is_valid(pin) && !busy;
                    if buttons(ui, ok, busy, "Sign test text", &mut close) || (go && ok) {
                        let (reader, der, pin) = (reader.clone(), cert.der.clone(), pin.clone());
                        self.run("Test signature worked", move || {
                            let digest = Hash::Sha256.digest(b"Licna test");
                            let alg = Algorithm::Pkcs1(Hash::Sha256);
                            readers::sign_digest(&reader, &der, &pin, alg, &digest).map(|_| ())
                        });
                    }
                }
                Dialog::Details { cert } => close = self.details(ui, cert),
                Dialog::NewApp { name, site } => {
                    subtitle(ui, "Connect an app");
                    muted(ui, "You get a key to paste into the app.");
                    field(ui, "Name", name, "Invoice desk", fresh, 40);
                    field(ui, "Website address, if it runs in a browser", site, "https://portal.example", false, 200);
                    let origin = tidy_origin(site);
                    if origin.is_err() {
                        note(ui, BAD, BAD_SOFT, "Use only the start of the address, like https://portal.example");
                    }
                    let clean = name.trim().to_string();
                    let taken = self.shared.lock().settings.apps.iter().any(|a| a.name == clean);
                    if taken {
                        note(ui, BAD, BAD_SOFT, "There is already an app with this name.");
                    }
                    self.show_error(ui);
                    let ok = !clean.is_empty() && !taken && origin.is_ok();
                    if buttons(ui, ok, false, "Create key", &mut close) {
                        match self.shared.change(|s| s.add_app(&clean, origin.ok().flatten())) {
                            Ok(key) => {
                                self.shared.log("Lična", format!("Connected {clean}"), true);
                                next = Some(Dialog::ShowKey { name: clean, key: Zeroizing::new(key) });
                            }
                            Err(e) => self.error = Some(e.to_string()),
                        }
                    }
                }
                Dialog::ShowKey { name, key } => {
                    subtitle(ui, &format!("Key for {name}"));
                    muted(ui, "Copy it now. It's shown only once. If you lose it, remove the app and connect it again.");
                    code(ui, key);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary(ui, true, "Copy key").clicked() {
                            ui.ctx().copy_text(key.to_string());
                            self.shared.toast("Key copied", true);
                        }
                        close = ui.button("Done").clicked();
                    });
                }
                Dialog::RemoveApp { name, key_hash } => {
                    subtitle(ui, &format!("Remove {name}?"));
                    muted(ui, "Its key stops working right away.");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if danger(ui, true, "Remove app").clicked() {
                            self.shared.change(|s| {
                                s.apps.retain(|a| a.key_hash != *key_hash);
                                s.log("Lična", format!("Removed {name}"), true);
                            });
                            close = true;
                        }
                        close |= ui.button("Keep it").clicked();
                    });
                }
            }
        });
        // A stray click beside the dialog mustn't lose a one-time key or hide card work.
        let sticky = self.job.is_some() || matches!(d, Dialog::ShowKey { .. });
        close |= response.should_close() && !sticky;
        if let Some(n) = next {
            self.open(n);
        } else if close {
            self.close();
        } else {
            self.dialog = Some(d);
        }
    }

    fn details(&mut self, ui: &mut Ui, c: &CertInfo) -> bool {
        subtitle(ui, c.purpose());
        ui.add_space(2.0);
        let key = if c.key_fid.is_some() {
            format!("RSA, {} bits", c.key_bits)
        } else {
            "None on this card".into()
        };
        for (k, v) in [
            ("Name", c.subject_full.clone()),
            ("Issued by", c.issuer.clone()),
            ("Valid", format!("{} to {}", day(c.not_before), day(c.not_after))),
            ("Private key", key),
            ("Serial number", c.serial.clone()),
            ("Fingerprint", c.fingerprint.clone()),
            ("Id for apps", c.id.clone()),
        ] {
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(vec2(120.0, 20.0), Layout::top_down(Align::LEFT), |ui| {
                    ui.set_width(120.0);
                    muted(ui, k);
                });
                ui.vertical(|ui| ui.add(Label::new(v).wrap().selectable(true)));
            });
        }
        ui.add_space(6.0);
        let mut close = false;
        ui.horizontal(|ui| {
            if primary(ui, true, "Save certificate…").clicked() {
                let pick = rfd::FileDialog::new()
                    .set_file_name(format!("{}.pem", c.subject))
                    .save_file();
                if let Some(path) = pick {
                    match std::fs::write(&path, c.pem()) {
                        Ok(()) => self.shared.toast("Certificate saved", true),
                        Err(e) => self.shared.toast(format!("Couldn't save: {e}"), false),
                    }
                }
            }
            if ui.button("Copy id").clicked() {
                ui.ctx().copy_text(c.id.clone());
                self.shared.toast("Copied", true);
            }
            close = ui.button("Close").clicked();
        });
        close
    }

    pub(super) fn last_try(&self, ui: &mut Ui, reader: &str) {
        let tries = {
            let g = self.shared.lock();
            g.readers.iter().find(|r| r.name == reader).and_then(|r| match &r.card {
                CardState::Ready(v) => v.tries_left,
                _ => None,
            })
        };
        if tries == Some(1) {
            note(ui, BAD, BAD_SOFT, "This is your last try. If this PIN is wrong, the card locks.");
        }
    }

    fn show_error(&self, ui: &mut Ui) {
        if let Some(e) = &self.error {
            note(ui, BAD, BAD_SOFT, e);
        }
    }
}

pub(super) fn modal(id: &str) -> Modal {
    Modal::new(Id::unique(id))
        .backdrop_color(Color32::from_black_alpha(110))
        .frame(
            Frame::new()
                .fill(PAPER)
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(24)),
        )
}

/// A PIN box. True when Enter was pressed in it.
pub(super) fn pin_field(ui: &mut Ui, label: &str, pin: &mut Pin, focus: bool, on: bool) -> bool {
    ui.add_space(4.0);
    let l = muted(ui, label);
    let r = ui
        .add_enabled(
            on,
            TextEdit::singleline(&mut **pin)
                .password(true)
                .char_limit(8)
                .font(FontId::monospace(18.0))
                .margin(Margin::symmetric(12, 9))
                .desired_width(180.0),
        )
        .labelled_by(l.id);
    if r.changed() {
        pin.retain(|c| c.is_ascii_digit());
    }
    if focus {
        r.request_focus();
    }
    r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
}

fn field(ui: &mut Ui, label: &str, text: &mut String, hint: &'static str, focus: bool, max: usize) {
    ui.add_space(4.0);
    let l = muted(ui, label);
    let r = ui
        .add(
            TextEdit::singleline(text)
                .hint_text(hint)
                .char_limit(max)
                .margin(Margin::symmetric(12, 9))
                .desired_width(f32::INFINITY),
        )
        .labelled_by(l.id);
    if focus {
        r.request_focus();
    }
}

/// The bottom row of a dialog. True when the main button was clicked.
fn buttons(ui: &mut Ui, ok: bool, busy: bool, main: &str, close: &mut bool) -> bool {
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        let go = primary(ui, ok, main).clicked();
        if ui.add_enabled(!busy, Button::new("Cancel")).clicked() {
            *close = true;
        }
        if busy {
            ui.spinner();
        }
        go
    })
    .inner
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

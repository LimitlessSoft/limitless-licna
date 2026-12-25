//! The window: its frame, the approval prompt and the picture option.
//! The four pages are in `pages`, the dialogs in `dialogs`.

mod dialogs;
mod pages;
#[cfg(test)]
mod tests;

use crate::state::{Pending, Server, Shared, APPROVAL_TIME};
use crate::theme::*;
use bridge_core::card::{pin_is_valid, KeySlot};
use bridge_core::crypto::{Algorithm, Hash};
use bridge_core::readers::{self, Scanner};
use bridge_core::{practice, Error};
use dialogs::Dialog;
pub use pages::tidy_up;
use eframe::egui::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

type Pin = Zeroizing<String>;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Cards,
    Apps,
    Browsers,
    Activity,
}

/// Card work running off the window's thread.
struct Job {
    done: mpsc::Receiver<Result<(), Error>>,
    success: &'static str,
}

struct Shot {
    path: PathBuf,
    frame: u32,
    saved: Arc<AtomicBool>,
}

pub struct App {
    shared: Arc<Shared>,
    page: Page,
    dialog: Option<Dialog>,
    /// Put the cursor in the first field of a dialog that just opened.
    fresh: bool,
    error: Option<String>,
    job: Option<Job>,
    approval_pin: Pin,
    approval_id: u64,
    shot: Option<Shot>,
}

/// Fills the throwaway settings used for pictures of a given page.
pub fn prepare_picture(shared: &Arc<Shared>, show: &str) {
    if show == "locked" {
        for _ in 0..3 {
            let _ = readers::with_card(practice::READER, |c| c.verify_pin("0000"));
        }
    }
    if matches!(show, "apps" | "activity" | "approve") {
        shared.change(|s| {
            let _ = s.add_app("Invoice desk", None);
            let _ = s.add_app("Client portal", Some("https://portal.example".into()));
            s.log("Lična", "PIN is right", true);
            s.log("Client portal", "Signature declined by you", false);
            s.log("Invoice desk", "Signed: Invoice 2041", true);
        });
    }
    shared.scan_once(&mut Scanner::default());
    if show != "approve" {
        return;
    }
    let hit = {
        let g = shared.lock();
        let c = g.certs().find(|(_, c)| c.slot == KeySlot::Signature);
        c.map(|(r, c)| (r.name.clone(), c.clone()))
    };
    if let Some((reader, cert)) = hit {
        shared.ask(Pending {
            id: 0,
            app: "Invoice desk".into(),
            reason: "Invoice 2042 for a client".into(),
            reader,
            cert,
            alg: Algorithm::Pkcs1(Hash::Sha256),
            digest: Hash::Sha256.digest(b"sample"),
            asked: Instant::now(),
            busy: false,
            error: None,
            reply: mpsc::channel().0,
        });
    }
}

impl App {
    pub fn new(shared: Arc<Shared>, screenshot: Option<PathBuf>, show: &str) -> Self {
        let mut app = App {
            shared,
            page: match show {
                "apps" | "new-app" | "key" => Page::Apps,
                "browsers" => Page::Browsers,
                "activity" => Page::Activity,
                _ => Page::Cards,
            },
            dialog: None,
            fresh: true,
            error: None,
            job: None,
            approval_pin: Pin::default(),
            approval_id: 0,
            shot: screenshot.map(|path| Shot { path, frame: 0, saved: Default::default() }),
        };
        if app.shot.is_some() {
            let cert = app.shared.lock().certs().next().map(|(_, c)| c.clone());
            app.dialog = Dialog::for_picture(show, cert);
        }
        app
    }

    fn open(&mut self, d: Dialog) {
        self.dialog = Some(d);
        self.fresh = true;
        self.error = None;
    }

    fn close(&mut self) {
        self.dialog = None;
        self.error = None;
    }

    /// Runs card work in the background; a real card can take seconds.
    fn run(&mut self, success: &'static str, work: impl FnOnce() -> Result<(), Error> + Send + 'static) {
        let (tx, done) = mpsc::channel();
        let shared = self.shared.clone();
        self.error = None;
        self.job = Some(Job { done, success });
        std::thread::spawn(move || {
            let _ = tx.send(work());
            shared.look_again();
            shared.repaint();
        });
    }

    fn poll_job(&mut self) {
        let Some(job) = &self.job else { return };
        let result = match job.done.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => Err(Error::Other("Something went wrong with the card. Try again.".into())),
        };
        let success = job.success;
        self.job = None;
        match result {
            Ok(()) => {
                self.close();
                self.shared.log("Lična", success, true);
                self.shared.toast(success, true);
            }
            Err(e) => {
                self.shared.log("Lična", e.to_string(), false);
                self.error = Some(e.to_string());
                self.fresh = true;
                if let Some(d) = &mut self.dialog {
                    d.clear_pin();
                }
            }
        }
    }

    /// Draws one frame of the whole window.
    pub fn draw(&mut self, ui: &mut Ui) {
        self.poll_job();
        Panel::left("nav")
            .exact_size(224.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(Frame::new().fill(SIDE).inner_margin(Margin::symmetric(14, 20)))
            .show(ui, |ui| self.sidebar(ui));
        CentralPanel::default().frame(Frame::new().fill(PAGE)).show(ui, |ui| {
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                Frame::new().inner_margin(Margin::symmetric(32, 26)).show(ui, |ui| {
                    ui.set_max_width(ui.available_width().min(880.0));
                    match self.page {
                        Page::Cards => self.cards(ui),
                        Page::Apps => self.apps(ui),
                        Page::Browsers => self.browsers(ui),
                        Page::Activity => self.activity(ui),
                    }
                });
            });
        });
        let ctx = ui.ctx().clone();
        let first = self.shared.lock().pending.first().cloned();
        match first {
            Some(p) => self.approval(&ctx, p),
            None => self.dialogs(&ctx),
        }
        self.toast(&ctx);
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(34.0, 24.0), Sense::hover());
            mini_card(ui.painter(), r);
            ui.label(RichText::new("Lična").color(PAPER).size(19.0).strong());
        });
        ui.add_space(18.0);
        for (page, text) in [
            (Page::Cards, "My card"),
            (Page::Apps, "Connected apps"),
            (Page::Browsers, "Browsers"),
            (Page::Activity, "Activity"),
        ] {
            let on = self.page == page;
            let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::click());
            r.widget_info(|| WidgetInfo::selected(Role::Button, true, on, text));
            let fill = if on {
                Color32::from_rgb(0x21, 0x4E, 0x44)
            } else if r.hovered() || r.has_focus() {
                Color32::from_rgb(0x1A, 0x3E, 0x36)
            } else {
                Color32::TRANSPARENT
            };
            ui.painter().rect_filled(rect, 8.0, fill);
            ui.painter().text(
                rect.left_center() + vec2(14.0, 0.0),
                Align2::LEFT_CENTER,
                text,
                FontId::proportional(15.5),
                if on { PAPER } else { SIDE_TEXT },
            );
            if r.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                self.page = page;
            }
        }
        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            let (dot, text) = match &self.shared.lock().server {
                Server::On(_) => (Color32::from_rgb(0x5F, 0xD3, 0xA8), "Ready for other apps"),
                Server::Off => (Color32::from_rgb(0x8C, 0x9B, 0x95), "App connection is off"),
                Server::Failed(_) => (Color32::from_rgb(0xF0, 0x9A, 0x8C), "App connection failed"),
            };
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 5.0, dot);
                ui.label(RichText::new(text).color(SIDE_TEXT).size(13.5));
            });
        });
    }

    fn approval(&mut self, ctx: &Context, p: Pending) {
        let fresh = self.approval_id != p.id;
        if fresh {
            self.approval_id = p.id;
            self.approval_pin = Pin::default();
        }
        let left = APPROVAL_TIME.saturating_sub(p.asked.elapsed()).as_secs();
        ctx.request_repaint_after(Duration::from_millis(500));
        dialogs::modal("approval").show(ctx, |ui| {
            ui.set_width(460.0);
            ui.label(RichText::new(format!("{} wants your signature", p.app)).size(19.0).strong());
            muted(ui, "Only approve this if you asked for it just now.");
            ui.add_space(4.0);
            Frame::new()
                .fill(PAGE)
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    muted(ui, "What the app says it's for");
                    ui.add(Label::new(RichText::new(&p.reason).strong()).wrap());
                    ui.add_space(4.0);
                    muted(ui, "Signed as");
                    ui.add(Label::new(RichText::new(&p.cert.subject).strong()).wrap());
                });
            let retry = p.error.is_some() && self.approval_pin.is_empty();
            let go = dialogs::pin_field(ui, "PIN", &mut self.approval_pin, fresh || retry, !p.busy);
            self.last_try(ui, &p.reader);
            if let Some(e) = &p.error {
                note(ui, BAD, BAD_SOFT, e);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let ok = pin_is_valid(&self.approval_pin) && !p.busy;
                if primary(ui, ok, "Approve and sign").clicked() || (go && ok) {
                    self.shared.approve(p.id, std::mem::take(&mut self.approval_pin));
                }
                if ui.add_enabled(!p.busy, Button::new("Decline")).clicked() {
                    self.shared.decline(p.id);
                }
                if p.busy {
                    ui.spinner();
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    muted(ui, format!("{left} s left"))
                });
            });
        });
    }

    fn toast(&mut self, ctx: &Context) {
        const SHOWN: Duration = Duration::from_secs(4);
        let (text, ok) = {
            let mut g = self.shared.lock();
            match &g.toast {
                Some((t, ok, since)) if since.elapsed() <= SHOWN => (t.clone(), *ok),
                _ => {
                    g.toast = None;
                    return;
                }
            }
        };
        ctx.request_repaint_after(Duration::from_millis(300));
        Area::new(Id::unique("toast"))
            .order(Order::Tooltip)
            .anchor(Align2::RIGHT_BOTTOM, vec2(-24.0, -24.0))
            .show(ctx, |ui| {
                Frame::new()
                    .fill(if ok { SIDE } else { BAD })
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(16, 11))
                    .show(ui, |ui| ui.label(RichText::new(text).color(PAPER)));
            });
    }

    fn picture(&mut self, ctx: &Context) {
        let Some(s) = &mut self.shot else { return };
        ctx.request_repaint();
        s.frame += 1;
        if s.saved.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        } else if s.frame == 120 {
            let (path, saved, again) = (s.path.clone(), s.saved.clone(), ctx.clone());
            let done = move |img: Arc<ColorImage>| {
                if let Err(e) = save_png(&path, &img) {
                    eprintln!("couldn't save the picture: {e}");
                    std::process::exit(1);
                }
                saved.store(true, Ordering::SeqCst);
                again.request_repaint();
            };
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(ScreenshotCallback::new(done)));
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.draw(ui);
        let ctx = ui.ctx().clone();
        self.picture(&ctx);
    }
}

fn save_png(path: &std::path::Path, img: &ColorImage) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let [w, h] = img.resolution();
    let bytes: Vec<u8> = img.pixels().iter().flat_map(|p| [p.r(), p.g(), p.b(), 255]).collect();
    image::save_buffer_with_format(
        path,
        &bytes,
        w as u32,
        h as u32,
        image::ExtendedColorType::Rgba8,
        image::ImageFormat::Png,
    )?;
    Ok(())
}

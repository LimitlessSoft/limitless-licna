//! The window: its frame, the approval prompt and the picture option.
//! Signing documents is in `sign`, checking them in `check`, the other pages in `pages`, the dialogs in
//! `dialogs`.

mod check;
mod dialogs;
mod pages;
mod sign;
#[cfg(test)]
mod tests;

use crate::state::{Pending, Server, Shared};
use crate::theme::*;
use crate::{clip, theme};
use bridge_core::card::KeySlot;
use bridge_core::crypto::{Algorithm, Hash};
use bridge_core::readers::{self, Scanner};
use bridge_core::practice;
use bridge_documents::mine::Mine;
use check::Checked;
use dialogs::{Approval, Dialog};
use limitless_ui::prelude::{
    Align, Backend, Badge, Color, Container, Decorations, Justify, Label, NavItem, ScrollView, Sizing, Stack, Text,
    Toast, ToastKind, Widget, Window,
};
use limitless_ui::Offscreen;
use pages::View;
pub use pages::tidy_up;
use sign::Desk;
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const SIZE: (f32, f32) = (1080.0, 740.0);

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Cards,
    Sign,
    Check,
    Apps,
    Browsers,
    Activity,
}

/// Card work running off the window's thread.
struct Job {
    done: mpsc::Receiver<Result<(), String>>,
    success: String,
    /// What the window does after it went well.
    after: fn(&App),
}

/// The window. It is changed only on its own thread: others leave news in
/// `Shared` and wake it, and `refresh` then brings it up to date.
#[derive(Clone)]
pub struct App(Rc<Inner>);

struct Inner {
    shared: Arc<Shared>,
    window: Window,
    /// Everything in the window except dialogs.
    root: Stack,
    page: Cell<Page>,
    nav: RefCell<Vec<(Page, NavItem)>>,
    /// Whether other apps can connect, at the bottom left.
    status: (Badge, Label),
    scroll: ScrollView,
    /// What the page on screen was made from.
    shown: RefCell<Option<View>>,
    /// The buttons and switches on that page.
    controls: RefCell<Vec<(String, Box<dyn Widget>)>>,
    dialog: RefCell<Option<Dialog>>,
    approval: RefCell<Option<Approval>>,
    job: RefCell<Option<Job>>,
    /// The document being signed.
    desk: Rc<RefCell<Desk>>,
    /// The document whose signatures are checked.
    checked: RefCell<Checked>,
    /// Where one's own signature is put together.
    bench: Rc<RefCell<Desk>>,
    /// The saved ones.
    mine: RefCell<Vec<Mine>>,
}

/// Fills the throwaway settings used for pictures of a given page.
fn prepare_picture(shared: &Arc<Shared>, show: &str) {
    if show == "locked" {
        for _ in 0..3 {
            let _ = readers::with_card(practice::READER, |c| c.verify_pin("0000"));
        }
    }
    if matches!(show, "apps" | "activity" | "approve") {
        shared.change(|s| {
            let _ = s.add_app("Fakture", None);
            let _ = s.add_app("Portal za klijente", Some("https://portal.example".into()));
            s.log("Lična", "PIN je ispravan", true);
            s.log("Portal za klijente", "Odbili ste potpis", false);
            s.log("Fakture", "Potpisano: Faktura 2041", true);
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
            app: "Fakture".into(),
            reason: "Faktura 2042 za klijenta".into(),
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

/// Saves a picture of a page or dialog, without opening a window.
pub fn picture(
    shared: &Arc<Shared>,
    show: &str,
    document: Option<&Path>,
    path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    const SCALE: f32 = 2.0;
    prepare_picture(shared, show);
    let app = App::new(shared.clone());
    app.0.page.set(match show {
        "apps" | "new-app" | "key" => Page::Apps,
        "browsers" => Page::Browsers,
        "activity" => Page::Activity,
        "sign" | "mine" => Page::Sign,
        "check" => Page::Check,
        _ => Page::Cards,
    });
    if show == "mine" {
        app.make_for_picture();
    }
    match document {
        Some(d) if show == "check" => app.check_for_picture(d),
        Some(d) => app.fill_for_picture(d),
        None => {}
    }
    app.refresh();
    let cert = shared.lock().certs().next().map(|(_, c)| c.clone());
    app.open_for_picture(show, cert);

    let (w, h) = ((SIZE.0 * SCALE) as u32, (SIZE.1 * SCALE) as u32);
    let mut screen = Offscreen::new(Text::load_default()?);
    let now = Instant::now();
    screen.render(Backend::Cpu, &app.window(), w, h, SCALE, now)?;
    // Again, when everything has faded in.
    let pixels = screen.render(Backend::Cpu, &app.window(), w, h, SCALE, now + Duration::from_secs(1))?;

    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let rgb: Vec<u8> = pixels.iter().flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8]).collect();
    image::save_buffer_with_format(path, &rgb, w, h, image::ExtendedColorType::Rgb8, image::ImageFormat::Png)?;
    Ok(())
}

impl App {
    pub fn new(shared: Arc<Shared>) -> Self {
        theme::apply();
        let window = Window::new("Lična").size(SIZE.0, SIZE.1).min_size(820.0, 560.0).decorations(Decorations::System);
        let root = Stack::horizontal()
            .spacing(0.0)
            .width(Sizing::Fill)
            .height(Sizing::Fill)
            .content_height(Sizing::Fill)
            .content_align(Align::Start);
        window.add(&root);
        let app = App(Rc::new(Inner {
            shared,
            window,
            root,
            page: Cell::new(Page::Cards),
            nav: RefCell::default(),
            status: (Badge::dot(), label("").size(13.5).color(SIDE_TEXT)),
            scroll: ScrollView::new(&gap(0.0)),
            shown: RefCell::default(),
            controls: RefCell::default(),
            dialog: RefCell::default(),
            approval: RefCell::default(),
            job: RefCell::default(),
            desk: Rc::default(),
            checked: RefCell::default(),
            bench: Rc::default(),
            mine: RefCell::new(bridge_documents::mine::load()),
        }));
        app.build();
        let me = Rc::downgrade(&app.0);
        app.0.shared.attach(limitless_ui::prelude::on_wake(move || {
            if let Some(me) = me.upgrade() {
                App(me).refresh();
            }
        }));
        app.refresh();
        app
    }

    pub fn window(&self) -> Window {
        self.0.window.clone()
    }

    /// Something for a widget to do. It must not keep the window alive, as the
    /// window has the widget.
    fn act(&self, f: impl Fn(&App) + 'static) -> impl Fn() + 'static {
        let me = Rc::downgrade(&self.0);
        move || {
            if let Some(me) = me.upgrade() {
                f(&App(me));
            }
        }
    }

    /// The parts that are always there.
    fn build(&self) {
        let name = label("Lična").wrap(false).size(19.0).bold(true).color(PAPER);
        let top = column(8.0, &[&line(&[&small_card(), &name], None), &gap(8.0)]);
        for (page, text) in [
            (Page::Cards, "Moja kartica"),
            (Page::Sign, "Potpisivanje"),
            (Page::Check, "Provera potpisa"),
            (Page::Apps, "Povezane aplikacije"),
            (Page::Browsers, "Pregledači"),
            (Page::Activity, "Aktivnost"),
        ] {
            let item = NavItem::new(text).colors(NAV);
            let go = self.act(move |me| {
                me.0.page.set(page);
                me.0.scroll.scroll_to_top();
                me.refresh();
            });
            item.on_click(move |_| go());
            #[cfg(test)]
            seen::add(seen::Kind::Control, || text.to_owned(), &item);
            top.add(&item);
            self.0.nav.borrow_mut().push((page, item));
        }
        let status = line(&[&self.0.status.0, &self.0.status.1], None);
        let side = Stack::vertical().width(Sizing::Fixed(224.0)).height(Sizing::Fill).padding(16.0);
        let side = side.background(SIDE).radius(0.0).justify(Justify::SpaceBetween);
        side.add(&top);
        side.add(&status);
        self.0.root.add(&side);
        self.0.root.add(&self.0.scroll);
        self.0.root.set_grow(&self.0.scroll, 1.0);
    }

    /// Brings everything on screen up to date.
    fn refresh(&self) {
        if self.0.shared.take_call() {
            self.0.window.bring_to_front();
        }
        self.poll_job();
        self.poll_desk();
        self.poll_check();
        self.show_page();
        self.show_status();
        self.show_approval();
        self.update_dialog();
        self.show_toast();
    }

    /// Makes the page again if what it shows has changed.
    fn show_page(&self) {
        let page = self.0.page.get();
        for (p, item) in self.0.nav.borrow().iter() {
            item.set_selected(*p == page);
        }
        let view = self.look(page);
        if self.0.shown.borrow().as_ref() == Some(&view) {
            return;
        }
        let focused = place_of_focus(&self.0.controls.borrow());
        take_controls();
        let content = self.page(&view);
        self.0.controls.replace(take_controls());
        *self.0.shown.borrow_mut() = Some(view);
        let whole = Stack::vertical().width(Sizing::Fill).max_width(944.0).padding(28.0);
        whole.add(&content);
        self.0.scroll.set_content(&whole);
        // Someone using the keyboard stays on the button they were on.
        if let Some((name, nth)) = focused {
            let controls = self.0.controls.borrow();
            if let Some((_, w)) = controls.iter().filter(|(n, _)| *n == name).nth(nth) {
                if w.focusable() {
                    w.focus();
                }
            }
        }
    }

    fn show_status(&self) {
        let (dot, text) = match &self.0.shared.lock().server {
            Server::On(_) => (Color::rgb(0x5FD3A8), "Spremna za aplikacije"),
            Server::Off => (Color::rgb(0x8C9B95), "Veza je isključena"),
            Server::Failed(_) => (Color::rgb(0xF09A8C), "Veza nije uspela"),
        };
        let _ = self.0.status.0.clone().color(dot);
        self.0.status.1.set_text(text);
    }

    fn show_toast(&self) {
        let Some((text, ok)) = self.0.shared.lock().toast.take() else { return };
        let kind = if ok { ToastKind::Success } else { ToastKind::Error };
        // One at a time: the next takes the place of the last.
        Toast::new(text).kind(kind).id("toast").show(&self.0.window);
    }

    fn copy(&self, text: &str, done: &str) {
        match clip::copy(text) {
            Ok(()) => self.0.shared.toast(done, true),
            Err(e) => self.0.shared.toast(format!("Kopiranje nije uspelo: {e}"), false),
        }
    }

    /// Runs card work in the background; a real card can take seconds.
    fn run(
        &self,
        success: impl Into<String>,
        after: fn(&App),
        work: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) {
        let (tx, done) = mpsc::channel();
        let shared = self.0.shared.clone();
        *self.0.job.borrow_mut() = Some(Job { done, success: success.into(), after });
        std::thread::spawn(move || {
            // Also wakes the window if the work panics.
            struct Wake(Arc<Shared>);
            impl Drop for Wake {
                fn drop(&mut self) {
                    self.0.look_again();
                    self.0.repaint();
                }
            }
            let _wake = Wake(shared);
            let tx = tx;
            let _ = tx.send(work());
        });
    }

    fn poll_job(&self) {
        let (result, success, after) = {
            let mut slot = self.0.job.borrow_mut();
            let Some(job) = &*slot else { return };
            let result = match job.done.try_recv() {
                Ok(r) => r,
                Err(mpsc::TryRecvError::Empty) => return,
                Err(_) => Err("Nešto nije u redu sa karticom. Pokušajte ponovo.".into()),
            };
            let (success, after) = (job.success.clone(), job.after);
            *slot = None;
            (result, success, after)
        };
        match result {
            Ok(()) => {
                self.close_dialog();
                after(self);
                self.0.shared.log("Lična", success.as_str(), true);
                self.0.shared.toast(success, true);
            }
            Err(e) => {
                self.0.shared.log("Lična", e.as_str(), false);
                self.dialog_refused(&e);
            }
        }
    }
}

/// Which control has the keyboard: its name, and how many with that name come
/// before it.
fn place_of_focus(controls: &[(String, Box<dyn Widget>)]) -> Option<(String, usize)> {
    let i = controls.iter().position(|(_, w)| w.has_focus())?;
    let name = &controls[i].0;
    Some((name.clone(), controls[..i].iter().filter(|(n, _)| n == name).count()))
}

//! The page for signing documents: one opens a PDF, puts a name, picture or
//! text anywhere on it, and signs it with the card. Also where one puts
//! together a signature of one's own.

use super::dialogs::{field, Work};
use super::pages::{day, spinner};
use super::{App, Page};
use crate::state;
use crate::theme::*;
use crate::words;
use bridge_core::card::KeySlot;
use bridge_core::cert::Validity;
use bridge_core::crypto::{Algorithm, Hash};
use bridge_core::readers::{self, CardState};
use bridge_core::CertInfo;
use bridge_documents::look::{self, Hand, Ink, Line};
use bridge_documents::mine::{self, Mine, Part, What};
use bridge_documents::{Document, Look, Picture, Problem, Stamp};
use limitless_ui::prelude::{
    after, request_frame, Action, Align, Bitmap, Canvas, Card, ComboBox, Constraints, Container, DragFn, Image,
    ImageStyle, Input, Key, Point, Rect, Size, Sizing, Slider, Stack, Text, TextArea, TextBox, Widget,
    WidgetBase,
};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use zeroize::Zeroizing;

/// How wide the tools beside the page are, and what is in them.
const TOOLS: f32 = 276.0;
const INSIDE: f32 = TOOLS - 40.0;
/// The tallest a page is shown.
const TALLEST: f32 = 760.0;
/// Pages and what is on them are drawn this wide, in pixels.
const PAGE_PIXELS: f32 = 1400.0;
const ITEM_PIXELS: f32 = 900.0;
/// The corner one pulls to change the size.
const CORNER: f32 = 12.0;
/// The smallest something can be made, in points.
const SMALLEST: f32 = 14.0;

/// The paper one puts a signature together on, in points.
const PAPER_SIZE: (f32, f32) = (360.0, 170.0);
/// One small picture among those to choose from.
const SAMPLE: (f32, f32) = (INSIDE / 2.0, 42.0);
/// The most degrees something goes up or down by.
const STEEPEST: f64 = 25.0;

const INKS: [(&str, Ink); 2] = [("Plava", Ink::Blue), ("Crna", Ink::Black)];

/// A certificate documents can be signed with, and what is against it now.
#[derive(Clone, PartialEq)]
pub(super) struct Signer {
    reader: String,
    cert: CertInfo,
    against: Option<&'static str>,
}

impl Signer {
    pub(super) fn all(g: &state::Inner) -> Vec<Self> {
        let locked = |r: &readers::Reader| matches!(&r.card, CardState::Ready(v) if v.tries_left == Some(0));
        g.certs()
            .filter(|(_, c)| c.slot == KeySlot::Signature)
            .map(|(r, c)| Signer {
                reader: r.name.clone(),
                cert: c.clone(),
                against: match c.validity() {
                    _ if c.key_fid.is_none() => Some("Na kartici nema privatnog ključa za ovaj sertifikat."),
                    _ if locked(r) => Some("PIN ove kartice je zaključan."),
                    Validity::Expired => Some("Sertifikat je istekao, pa potpis ne bi važio."),
                    Validity::NotYet => Some("Sertifikat još ne važi."),
                    Validity::Valid { .. } => None,
                },
            })
            .collect()
    }
}

/// What an item is made from.
enum Kind {
    Name { name: String, hand: Hand, ink: Ink, stroke: bool, angle: f32 },
    Line { line: Line, angle: f32 },
    Mine { mine: Mine, ink: Ink },
    Text { text: String, ink: Ink },
    Picture { from: image::DynamicImage, without_paper: bool },
}

impl Kind {
    fn look(&self) -> Look {
        match self {
            Kind::Name { name, hand, ink, stroke, angle } => look::signature(name, *hand, *ink, *stroke, *angle),
            Kind::Line { line, angle } => look::line(*line, Ink::Blue, *angle),
            Kind::Mine { mine, ink } => mine.look(*ink),
            Kind::Text { text, ink } => look::text(text, *ink),
            Kind::Picture { from, without_paper } => look::picture(from, *without_paper),
        }
    }

    fn words(&self) -> String {
        match self {
            Kind::Name { name: s, .. } | Kind::Text { text: s, .. } => s.clone(),
            Kind::Mine { mine, .. } => mine.words(),
            Kind::Line { .. } | Kind::Picture { .. } => "Slika potpisa".into(),
        }
    }

    /// Whether it is a signature. Text and lines alone aren't one.
    fn signs(&self) -> bool {
        matches!(self, Kind::Name { .. } | Kind::Mine { .. } | Kind::Picture { .. })
    }

    /// Changes the angle, of what has one.
    fn turn(&mut self, to: f32) {
        if let Kind::Name { angle, .. } | Kind::Line { angle, .. } = self {
            *angle = to;
        }
    }
}

/// Something on a page. Its place is in points from the page's top left.
struct Item {
    page: usize,
    x: f32,
    y: f32,
    scale: f32,
    kind: Kind,
    look: Look,
    picture: Option<Bitmap>,
}

impl Item {
    fn new(kind: Kind) -> Self {
        let mut item = Item { page: 0, x: 0.0, y: 0.0, scale: 1.0, look: kind.look(), kind, picture: None };
        item.draw();
        item
    }

    fn size(&self) -> (f32, f32) {
        (self.look.width * self.scale, self.look.height * self.scale)
    }

    fn covers(&self, other: &Item) -> bool {
        let ((w, h), (ow, oh)) = (self.size(), other.size());
        let beside = self.x + w <= other.x || other.x + ow <= self.x;
        let above = self.y + h <= other.y || other.y + oh <= self.y;
        self.page == other.page && !beside && !above
    }

    fn draw(&mut self) {
        self.look = self.kind.look();
        self.picture = if self.look.is_blank() { None } else { self.look.picture(ITEM_PIXELS).ok().map(bitmap) };
    }

    /// As big as signatures usually are on such a page.
    fn usual_size(&mut self, page: (f32, f32)) {
        self.scale = (page.0 * 0.4 / self.look.width).min(1.0);
        self.fit(page);
    }

    /// Puts its middle here, or as near as the page allows.
    fn center(&mut self, at: (f32, f32), page: (f32, f32)) {
        let (w, h) = self.size();
        (self.x, self.y) = (at.0 - w / 2.0, at.1 - h / 2.0);
        self.fit(page);
    }

    /// Keeps it on the page, made smaller if it is bigger than that.
    fn fit(&mut self, page: (f32, f32)) {
        let most = (page.0 / self.look.width).min(page.1 / self.look.height);
        let least = SMALLEST / self.look.width.max(self.look.height);
        self.scale = self.scale.max(least).min(most);
        let (w, h) = self.size();
        self.x = self.x.min(page.0 - w).max(0.0);
        self.y = self.y.min(page.1 - h).max(0.0);
    }
}

fn bitmap(p: Picture) -> Bitmap {
    Bitmap::from_rgba(p.width, p.height, p.rgba)
}

struct Open {
    path: PathBuf,
    document: Document,
    page: usize,
    seen: Option<Bitmap>,
}

/// The document being signed and everything put on it.
#[derive(Default)]
pub(super) struct Desk {
    open: Option<Open>,
    /// Empty paper of this size in place of a document: a signature is being
    /// put together on it.
    paper: Option<(f32, f32)>,
    /// Which saved signature that is. None for a new one.
    editing: Option<usize>,
    items: Vec<Item>,
    chosen: Option<usize>,
    /// The signature that follows the mouse until one clicks where it goes.
    held: Option<Item>,
    /// The certificate to sign with, if there are several.
    signer: Option<String>,
    opening: Option<(PathBuf, mpsc::Receiver<Result<Document, Problem>>)>,
    drawing: Option<mpsc::Receiver<Result<Picture, Problem>>>,
    /// Where the last signed document is.
    saved: Option<PathBuf>,
    /// Where the document goes that is being signed now.
    target: Option<PathBuf>,
    /// Goes up when the page has to be made again.
    pub(super) change: u64,
}

impl Desk {
    fn page_size(&self) -> (f32, f32) {
        if let Some(size) = self.paper {
            return size;
        }
        let page = self.open.as_ref().and_then(|o| o.document.pages.get(o.page));
        page.map_or((1.0, 1.0), |p| (p.width.max(1.0), p.height.max(1.0)))
    }

    fn page(&self) -> usize {
        self.open.as_ref().map_or(0, |o| o.page)
    }

    fn choose(&mut self, n: Option<usize>) {
        if self.chosen != n {
            self.chosen = n;
            self.change += 1;
        }
    }

    fn remove_chosen(&mut self) {
        if let Some(n) = self.chosen.take() {
            self.items.remove(n);
            self.change += 1;
        }
    }

    fn add(&mut self, kind: Kind) {
        let size = self.page_size();
        let mut item = Item { page: self.page(), ..Item::new(kind) };
        if self.paper.is_some() {
            // Parts of a signature may lie over each other, each a bit lower.
            let (w, h) = item.size();
            let lower = (self.items.len() % 5) as f32 * 22.0;
            (item.x, item.y) = ((size.0 - w) / 2.0, (size.1 - h) / 3.0 + lower);
            item.fit(size);
            return self.put(item);
        }
        // Where one usually signs, and not right on top of what is there.
        (item.x, item.y) = (size.0 * 0.55, size.1 * 0.75);
        item.usual_size(size);
        while let Some(i) = self.items.iter().find(|i| i.covers(&item)) {
            let above = i.y - item.size().1 - 6.0;
            if above < 0.0 {
                break;
            }
            item.y = above;
        }
        self.put(item);
    }

    fn put(&mut self, item: Item) {
        self.items.push(item);
        self.chosen = Some(self.items.len() - 1);
        self.change += 1;
    }

    /// Changes the chosen item without making the page's boxes again.
    fn edit(&mut self, f: impl FnOnce(&mut Kind)) {
        let size = self.page_size();
        if let Some(item) = self.chosen.and_then(|n| self.items.get_mut(n)) {
            f(&mut item.kind);
            item.draw();
            item.fit(size);
        }
        request_frame();
    }

    /// Whether a page has a signature to see.
    fn has_signature(&self) -> bool {
        self.items.iter().any(|i| i.kind.signs() && !i.look.is_blank())
    }

    /// Lets a signature follow the mouse.
    fn hold(&mut self, kind: Kind) {
        let mut item = Item::new(kind);
        item.usual_size(self.page_size());
        self.held = Some(item);
        self.chosen = None;
        self.change += 1;
    }

    fn let_go(&mut self) {
        if self.held.take().is_some() {
            self.change += 1;
        }
    }

    /// Puts the held signature here, in points on the open page.
    fn stamp_at(&mut self, at: (f32, f32)) {
        if let Some(mut item) = self.held.take() {
            item.page = self.page();
            item.center(at, self.page_size());
            self.put(item);
        }
    }

    fn stamps(&self) -> Vec<Stamp> {
        let shown = self.items.iter().filter(|i| !i.look.is_blank());
        shown
            .map(|i| {
                let (width, height) = i.size();
                let words = i.kind.words();
                Stamp { page: i.page, x: i.x, y: i.y, width, height, look: i.look.clone(), words }
            })
            .collect()
    }
}

/// The page of the document, with everything on it that can be moved.
#[derive(Clone)]
struct Sheet(Rc<SheetInner>);

struct SheetInner {
    base: WidgetBase,
    desk: Rc<RefCell<Desk>>,
    /// Another item was chosen, or one was removed.
    changed: Rc<dyn Fn()>,
    /// The held signature was put on the page.
    stamped: Rc<dyn Fn()>,
}

impl Sheet {
    fn new(desk: Rc<RefCell<Desk>>, changed: impl Fn() + 'static, stamped: impl Fn() + 'static) -> Self {
        let (changed, stamped) = (Rc::new(changed), Rc::new(stamped));
        Sheet(Rc::new(SheetInner { base: WidgetBase::default(), desk, changed, stamped }))
    }

    /// Where on the page this is, in points.
    fn on_page(&self, at: Point) -> (f32, f32) {
        let (r, zoom) = (self.rect(), self.zoom());
        ((at.x - r.x) / zoom, (at.y - r.y) / zoom)
    }

    /// Pixels in the window for one point on the page.
    fn zoom(&self) -> f32 {
        self.rect().w / self.0.desk.borrow().page_size().0
    }

    fn place(&self, i: &Item) -> Rect {
        let (r, zoom, (w, h)) = (self.rect(), self.zoom(), i.size());
        Rect::new(Point::new(r.x + i.x * zoom, r.y + i.y * zoom), Size::new(w * zoom, h * zoom))
    }

    /// Runs the change once the window has let go of its widgets.
    fn tell(&self) {
        let changed = self.0.changed.clone();
        after(Duration::ZERO, move || changed());
    }
}

fn corner(r: Rect) -> Rect {
    let from = Point::new(r.x + r.w - CORNER / 2.0, r.y + r.h - CORNER / 2.0);
    Rect::new(from, Size::new(CORNER, CORNER))
}

impl Widget for Sheet {
    fn base(&self) -> &WidgetBase {
        &self.0.base
    }

    fn layout(&self, _: &Text, origin: Point, constraints: Constraints) -> Size {
        let (w, h) = self.0.desk.borrow().page_size();
        let zoom = (constraints.max.w / w).min(TALLEST / h);
        let size = Size::new(w * zoom, h * zoom);
        self.0.base.set_rect(Rect::new(origin, size));
        size
    }

    fn paint(&self, canvas: &mut Canvas, input: &Input) {
        let r = self.rect();
        if let Some(at) = input.mouse.filter(|at| r.contains(*at)) {
            let at = self.on_page(at);
            let mut desk = self.0.desk.borrow_mut();
            let size = desk.page_size();
            if let Some(held) = &mut desk.held {
                held.center(at, size);
            }
        }
        let desk = self.0.desk.borrow();
        canvas.fill_rect(r, PAPER);
        match desk.open.as_ref().and_then(|o| o.seen.as_ref()) {
            Some(b) => canvas.draw_image(b, r, ImageStyle::default()),
            // The line one writes on. It is not a part of the signature.
            None if desk.paper.is_some() => {
                let y = r.y + r.h * 0.66;
                canvas.stroke_line(Point::new(r.x + 24.0, y), Point::new(r.x + r.w - 24.0, y), 1.0, LINE);
            }
            None => canvas.draw_text("Učitavam stranu…", Point::new(r.x + 20.0, r.y + 20.0), 15.0, MUTED),
        }
        canvas.stroke_rounded_rect(r, 0.0, 1.0, LINE);
        for (n, i) in desk.items.iter().enumerate().filter(|(_, i)| i.page == desk.page()) {
            let place = self.place(i);
            if let Some(b) = &i.picture {
                canvas.with_clip(r, |c| c.draw_image(b, place, ImageStyle::default()));
            }
            if desk.chosen == Some(n) {
                canvas.stroke_rounded_rect(place, 2.0, 1.5, ACCENT);
                canvas.fill_rounded_rect(corner(place), 3.0, ACCENT);
            } else if i.picture.is_none() {
                canvas.stroke_rounded_rect(place, 2.0, 1.0, MUTED);
            }
        }
        if let Some(held) = &desk.held {
            canvas.stroke_rounded_rect(r, 0.0, 2.0, ACCENT);
            if input.mouse.is_some_and(|at| r.contains(at)) {
                let place = self.place(held);
                if let Some(b) = &held.picture {
                    canvas.with_clip(r, |c| c.draw_image(b, place, ImageStyle::default()));
                }
                canvas.stroke_rounded_rect(place, 2.0, 1.0, ACCENT);
            }
        }
    }

    fn click(&self, press: Point, release: Point, out: &mut Vec<Action>) {
        let r = self.rect();
        if self.0.desk.borrow().held.is_some() && r.contains(press) && r.contains(release) {
            let at = self.on_page(release);
            self.0.desk.borrow_mut().stamp_at(at);
            let stamped = self.0.stamped.clone();
            out.push(Box::new(move || stamped()));
        }
    }

    fn drag_start(&self, at: Point) -> Option<DragFn> {
        if !self.rect().contains(at) || self.0.desk.borrow().held.is_some() {
            return None;
        }
        self.focus();
        let zoom = self.zoom();
        let (hit, pull) = {
            let desk = self.0.desk.borrow();
            let here = || desk.items.iter().enumerate().filter(|(_, i)| i.page == desk.page());
            let near = |r: Rect| {
                let c = corner(r);
                Rect::new(Point::new(c.x - 4.0, c.y - 4.0), Size::new(c.w + 8.0, c.h + 8.0)).contains(at)
            };
            let pull = here().find(|(n, i)| desk.chosen == Some(*n) && near(self.place(i))).map(|(n, _)| n);
            // The one drawn last is on top.
            (pull.or_else(|| here().filter(|(_, i)| self.place(i).contains(at)).last().map(|(n, _)| n)), pull.is_some())
        };
        let before = self.0.desk.borrow().chosen;
        self.0.desk.borrow_mut().choose(hit);
        if before != hit {
            self.tell();
        }
        let n = hit?;
        let desk = self.0.desk.clone();
        let (x, y, scale, width) = {
            let desk = desk.borrow();
            let i = &desk.items[n];
            (i.x, i.y, i.scale, i.size().0)
        };
        Some(Box::new(move |to| {
            let mut desk = desk.borrow_mut();
            let size = desk.page_size();
            let Some(i) = desk.items.get_mut(n) else { return };
            let (dx, dy) = ((to.x - at.x) / zoom, (to.y - at.y) / zoom);
            if pull {
                // Only as big as there is room beside and below it.
                let room = ((size.0 - x) / i.look.width).min((size.1 - y) / i.look.height);
                i.scale = (scale * (width + dx) / width).min(room);
            } else {
                (i.x, i.y) = (x + dx, y + dy);
            }
            i.fit(size);
            request_frame();
        }))
    }

    fn key(&self, key: &Key) -> bool {
        let mut desk = self.0.desk.borrow_mut();
        let size = desk.page_size();
        let Some(n) = desk.chosen else { return false };
        let step = match key {
            Key::Delete | Key::Backspace => {
                desk.remove_chosen();
                self.tell();
                return true;
            }
            Key::Left => (-1.0, 0.0),
            Key::Right => (1.0, 0.0),
            Key::Up => (0.0, -1.0),
            Key::Down => (0.0, 1.0),
            _ => return false,
        };
        let i = &mut desk.items[n];
        (i.x, i.y) = (i.x + step.0, i.y + step.1);
        i.fit(size);
        request_frame();
        true
    }

    fn focusable(&self) -> bool {
        self.0.desk.borrow().chosen.is_some()
    }
}

type Looks = dyn Fn(&Desk) -> (String, Vec<Look>);
type Pick = dyn Fn(&mut Kind, usize);

/// Small pictures to choose one from: the same name in every hand, or every
/// stroke. They follow what is on the desk.
#[derive(Clone)]
struct Samples(Rc<SamplesInner>);

struct SamplesInner {
    base: WidgetBase,
    desk: Rc<RefCell<Desk>>,
    count: usize,
    /// What the pictures are of, and the pictures, made when that changes.
    looks: Box<Looks>,
    made: RefCell<Option<(String, Vec<Option<Bitmap>>)>>,
    chosen: Cell<usize>,
    pick: Rc<Pick>,
}

impl Samples {
    fn new(
        desk: &Rc<RefCell<Desk>>,
        count: usize,
        chosen: usize,
        looks: impl Fn(&Desk) -> (String, Vec<Look>) + 'static,
        pick: impl Fn(&mut Kind, usize) + 'static,
    ) -> Self {
        Samples(Rc::new(SamplesInner {
            base: WidgetBase::default(),
            desk: desk.clone(),
            count,
            looks: Box::new(looks),
            made: RefCell::default(),
            chosen: Cell::new(chosen),
            pick: Rc::new(pick),
        }))
    }

    fn cell(&self, n: usize) -> Rect {
        let r = self.rect();
        let at = Point::new(r.x + (n % 2) as f32 * SAMPLE.0, r.y + (n / 2) as f32 * SAMPLE.1);
        Rect::new(at, Size::new(SAMPLE.0, SAMPLE.1))
    }

    fn choose(&self, n: usize) {
        self.0.chosen.set(n);
        self.0.desk.borrow_mut().edit(|k| (self.0.pick)(k, n));
    }
}

impl Widget for Samples {
    fn base(&self) -> &WidgetBase {
        &self.0.base
    }

    fn layout(&self, _: &Text, origin: Point, _: Constraints) -> Size {
        let size = Size::new(INSIDE, self.0.count.div_ceil(2) as f32 * SAMPLE.1);
        self.0.base.set_rect(Rect::new(origin, size));
        size
    }

    fn paint(&self, canvas: &mut Canvas, input: &Input) {
        let mut made = self.0.made.borrow_mut();
        let (of, looks) = (self.0.looks)(&self.0.desk.borrow());
        if made.as_ref().is_none_or(|m| m.0 != of) {
            let draw = |l: &Look| if l.is_blank() { None } else { l.picture(SAMPLE.0 * 2.0).ok().map(bitmap) };
            *made = Some((of, looks.iter().map(draw).collect()));
        }
        for (n, b) in made.iter().flat_map(|m| &m.1).enumerate() {
            let r = self.cell(n).inset(2.0);
            let chosen = n == self.0.chosen.get();
            if chosen {
                canvas.fill_rounded_rect(r, 6.0, ACCENT_SOFT);
            } else if input.mouse.is_some_and(|m| r.contains(m)) {
                canvas.fill_rounded_rect(r, 6.0, QUIET);
            }
            canvas.stroke_rounded_rect(r, 6.0, if chosen { 1.5 } else { 1.0 }, if chosen { ACCENT } else { LINE });
            let Some(b) = b else { continue };
            let room = r.inset(5.0);
            let zoom = (room.w / b.width() as f32).min(room.h / b.height() as f32);
            let size = Size::new(b.width() as f32 * zoom, b.height() as f32 * zoom);
            let at = Point::new(room.x + (room.w - size.w) / 2.0, room.y + (room.h - size.h) / 2.0);
            canvas.draw_image(b, Rect::new(at, size), ImageStyle::default());
        }
        if self.has_focus() {
            canvas.stroke_rounded_rect(self.cell(self.0.chosen.get()), 8.0, 2.0, ACCENT);
        }
    }

    fn click(&self, press: Point, release: Point, out: &mut Vec<Action>) {
        let hit = (0..self.0.count).find(|n| self.cell(*n).contains(press) && self.cell(*n).contains(release));
        if let Some(n) = hit {
            let me = self.clone();
            out.push(Box::new(move || me.choose(n)));
        }
    }

    fn key(&self, key: &Key) -> bool {
        let now = self.0.chosen.get();
        let to = match key {
            Key::Left => now.checked_sub(1),
            Key::Right => Some(now + 1),
            Key::Up => now.checked_sub(2),
            Key::Down => Some(now + 2),
            _ => return false,
        };
        if let Some(n) = to.filter(|n| *n < self.0.count) {
            self.choose(n);
        }
        true
    }

    fn focusable(&self) -> bool {
        true
    }
}

/// Work on another thread. Its end wakes the window, also if it panics, as a
/// damaged document may cause; the receiver then finds nobody to hear from.
pub(super) fn aside<T: Send + 'static>(shared: &Arc<state::Shared>, work: impl FnOnce() -> T + Send + 'static) -> mpsc::Receiver<T> {
    struct Wake(Arc<state::Shared>);
    impl Drop for Wake {
        fn drop(&mut self) {
            self.0.repaint();
        }
    }
    let (tx, rx) = mpsc::channel();
    let wake = Wake(shared.clone());
    std::thread::spawn(move || {
        let _wake = wake;
        let tx = tx;
        let _ = tx.send(work());
    });
    rx
}

/// What came from such work: nothing yet, or how it went.
pub(super) fn news<T>(from: &mpsc::Receiver<Result<T, Problem>>) -> Option<Result<T, Problem>> {
    match from.try_recv() {
        Ok(r) => Some(r),
        Err(mpsc::TryRecvError::Empty) => None,
        Err(mpsc::TryRecvError::Disconnected) => Some(Err(Problem::NotPdf)),
    }
}

/// A list to choose one from.
fn choice(name: &str, all: &[&str], now: usize, f: impl Fn(usize) + 'static) -> Stack {
    let c = ComboBox::new(all.iter().copied()).selected(now).width(INSIDE);
    c.on_change(move |c| f(c.selected_index().unwrap_or(0)));
    field(name, &c)
}

fn ink_at(n: usize) -> Ink {
    INKS.get(n).map_or(Ink::Blue, |i| i.1)
}

fn ink_choice(desk: &Rc<RefCell<Desk>>, now: Ink) -> Stack {
    let desk = desk.clone();
    choice("Boja", &INKS.map(|i| i.0), INKS.iter().position(|i| i.1 == now).unwrap_or(0), move |n| {
        desk.borrow_mut().edit(|k| match k {
            Kind::Name { ink, .. } | Kind::Text { ink, .. } | Kind::Mine { ink, .. } => *ink = ink_at(n),
            Kind::Line { .. } | Kind::Picture { .. } => {}
        })
    })
}

/// Which hand the name is in, shown with the name itself.
fn hand_choice(desk: &Rc<RefCell<Desk>>, now: Hand) -> Stack {
    let looks = |desk: &Desk| {
        let name = match desk.chosen.and_then(|n| desk.items.get(n)).map(|i| &i.kind) {
            Some(Kind::Name { name, .. }) if !name.trim().is_empty() => name.trim().to_owned(),
            _ => "Potpis".into(),
        };
        let all = Hand::ALL.iter().map(|h| look::signature(&name, *h, Ink::Blue, false, 0.0)).collect();
        (name, all)
    };
    let at = Hand::ALL.iter().position(|h| *h == now).unwrap_or(0);
    let all = Samples::new(desk, Hand::ALL.len(), at, looks, |k, n| {
        if let Kind::Name { hand, .. } = k {
            *hand = Hand::ALL[n];
        }
    });
    field("Rukopis", &all)
}

fn line_choice(desk: &Rc<RefCell<Desk>>, now: Line) -> Stack {
    let looks = |_: &Desk| (String::new(), Line::ALL.iter().map(|l| look::line(*l, Ink::Blue, 0.0)).collect());
    let at = Line::ALL.iter().position(|l| *l == now).unwrap_or(0);
    let all = Samples::new(desk, Line::ALL.len(), at, looks, |k, n| {
        if let Kind::Line { line, .. } = k {
            *line = Line::ALL[n];
        }
    });
    field("Oblik poteza", &all)
}

fn angle_choice(desk: &Rc<RefCell<Desk>>, now: f32) -> Stack {
    let s = Slider::new(-STEEPEST, STEEPEST).step(1.0).value(now as f64).length(INSIDE);
    let desk = desk.clone();
    s.on_change(move |_, v| desk.borrow_mut().edit(|k| k.turn(v as f32)));
    field("Nagib", &s)
}

/// A saved signature as it looks, on white.
fn mine_picture(m: &Mine) -> Stack {
    let s = Stack::vertical().width(Sizing::Fill);
    if let Ok(p) = m.look(Ink::Blue).picture(ITEM_PIXELS) {
        s.add(&Image::from_bitmap(bitmap(p)).width(Sizing::Fixed(INSIDE * 0.5)).height(Sizing::Fixed(46.0)));
    }
    s
}

impl App {
    // ---- What the page shows ----

    pub(super) fn sign_page(&self, signers: &[Signer], busy: bool) -> Stack {
        let under = "Potpišite PDF sertifikatom sa lične karte. Svoje ime, sliku potpisa ili tekst stavite bilo gde na stranu.";
        let page = column(14.0, &[&title("Potpisivanje", under)]);
        if self.0.bench.borrow().paper.is_some() {
            return self.making_page();
        }
        let desk = self.0.desk.borrow();
        if desk.opening.is_some() {
            page.add(&paper(&[&spinner("Otvaram dokument…")]));
            return page;
        }
        let Some(open) = &desk.open else {
            if let Some(path) = &desk.saved {
                page.add(&self.saved(path));
            }
            page.add(&paper(&[
                &subtitle(if desk.saved.is_some() { "Još jedan dokument" } else { "Izaberite dokument" }),
                &muted("Dokument ostaje na ovom računaru. Original se ne menja: potpisan dokument se čuva kao novi fajl."),
                &gap(4.0),
                &line(&[&primary("Izaberi PDF…", self.act(App::pick_document))], None),
            ]));
            page.add(&self.all_mine());
            return page;
        };
        let changed = self.act(App::refresh);
        let sheet = Sheet::new(self.0.desk.clone(), changed, self.act(App::stamped));
        #[cfg(test)]
        seen::add(seen::Kind::Field, || "Strana".into(), &sheet);
        let tools = wide(TOOLS, &column(14.0, &[&self.about(open), &self.signing(&desk, signers, busy), &self.adding(&desk)]));
        page.add(&line(&[&sheet, &tools], Some(0)).spacing(18.0).content_align(Align::Start));
        page
    }

    fn saved(&self, path: &Path) -> Card {
        let place = path.display().to_string();
        let to = path.to_owned();
        let show = button("Otvori dokument", self.act(move |me| me.show_file(&to)));
        let to = path.to_owned();
        let check = button("Proveri potpise", self.act(move |me| me.check_file(to.clone())));
        let head = subtitle("Dokument je potpisan");
        paper(&[&chip("Potpisano", ACCENT, ACCENT_SOFT), &head, &code(&place), &line(&[&show, &check], None)])
    }

    fn about(&self, open: &Open) -> Card {
        let name = open.path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let area = paper(&[&two_lines(&name, &format!("Strana {} od {}", open.page + 1, open.document.pages.len()))]);
        if open.document.pages.len() > 1 {
            let back = button("Prethodna", self.act(|me| me.turn(-1)));
            back.set_enabled(open.page > 0);
            let on = button("Sledeća", self.act(|me| me.turn(1)));
            on.set_enabled(open.page + 1 < open.document.pages.len());
            area.add(&line(&[&back, &on], None));
        }
        area.add(&button("Zatvori dokument", self.act(App::close_document)));
        area
    }

    /// The buttons that add something, and what can be changed on the chosen one.
    fn adding(&self, desk: &Desk) -> Card {
        let name = button("Potpis", self.act(App::add_name));
        let text = button("Tekst", self.act(App::add_text));
        let picture = button("Slika…", self.act(App::pick_picture));
        let area = paper(&[&subtitle("Dodaj na stranu"), &line(&[&name, &text, &picture], None).spacing(6.0)]);
        for (n, m) in self.0.mine.borrow().iter().enumerate() {
            let add = button("Dodaj", self.act(move |me| me.add_mine(n)));
            area.add(&line(&[&mine_picture(m), &add], Some(0)));
        }
        let make = button("Napravi svoj potpis", self.act(|me| me.make_mine(None)));
        let Some(item) = desk.chosen.and_then(|n| desk.items.get(n)) else {
            area.add(&make);
            return area;
        };
        area.add(&rule().margin(4.0));
        self.editor(&area, &self.0.desk, item);
        area.add(&rule().margin(4.0));
        area.add(&make);
        area
    }

    /// What can be changed on an item, on a document or on one's own signature.
    fn editor(&self, area: &Card, on: &Rc<RefCell<Desk>>, item: &Item) {
        let making = on.borrow().paper.is_some();
        let edit = |f: fn(&mut Kind, String)| {
            let desk = on.clone();
            move |text: String| desk.borrow_mut().edit(|k| f(k, text))
        };
        match &item.kind {
            Kind::Name { name, hand, ink, stroke, angle } => {
                let typed = TextBox::new().width(INSIDE).max_length(60).placeholder("Ime i prezime");
                typed.set_text(name);
                let f = edit(|k, text| {
                    if let Kind::Name { name, .. } = k {
                        *name = text;
                    }
                });
                typed.on_change(move |b| f(b.text()));
                area.add(&field(if making { "Slova" } else { "Ime na potpisu" }, &typed));
                area.add(&hand_choice(on, *hand));
                area.add(&angle_choice(on, *angle));
                if making {
                    // Strokes are parts of their own there, and the ink is chosen on the document.
                    return self.last_tools(area, on);
                }
                area.add(&ink_choice(on, *ink));
                let desk = on.clone();
                area.add(&switch(*stroke, "Potez ispod imena", "Kao brz potez olovkom.", move |on| {
                    desk.borrow_mut().edit(|k| {
                        if let Kind::Name { stroke, .. } = k {
                            *stroke = on;
                        }
                    })
                }));
            }
            Kind::Line { line, angle } => {
                area.add(&line_choice(on, *line));
                area.add(&angle_choice(on, *angle));
            }
            Kind::Mine { ink, .. } => area.add(&ink_choice(on, *ink)),
            Kind::Text { text, ink } => {
                let typed = TextArea::new().width(INSIDE).rows(4).max_length(600).word_wrap(true);
                typed.set_text(text);
                let f = edit(|k, new| {
                    if let Kind::Text { text, .. } = k {
                        *text = new;
                    }
                });
                typed.on_change(move |b| f(b.text()));
                area.add(&field("Tekst na strani", &typed));
                area.add(&ink_choice(on, *ink));
            }
            Kind::Picture { without_paper, .. } => {
                let desk = on.clone();
                area.add(&switch(*without_paper, "Ukloni papir", "Ostaje samo ono što je napisano.", move |on| {
                    desk.borrow_mut().edit(|k| {
                        if let Kind::Picture { without_paper, .. } = k {
                            *without_paper = on;
                        }
                    })
                }));
            }
        }
        self.last_tools(area, on);
    }

    fn last_tools(&self, area: &Card, on: &Rc<RefCell<Desk>>) {
        area.add(&muted("Prevucite da pomerite. Za veličinu povucite donji desni ugao."));
        let (making, on) = (on.borrow().paper.is_some(), on.clone());
        area.add(&button(if making { "Ukloni deo" } else { "Ukloni sa strane" }, self.act(move |me| {
            on.borrow_mut().remove_chosen();
            me.refresh();
        })));
    }

    // ---- One's own signature ----

    fn all_mine(&self) -> Card {
        let area = paper(&[&subtitle("Moji potpisi")]);
        let all = self.0.mine.borrow();
        if all.is_empty() {
            area.add(&muted("Složite potpis od slova i poteza. Ostaje sačuvan u programu, samo na ovom računaru."));
        }
        for (n, m) in all.iter().enumerate() {
            let edit = button("Izmeni", self.act(move |me| me.make_mine(Some(n))));
            let forget = button("Obriši", self.act(move |me| me.ask_forget(n)));
            area.add(&line(&[&mine_picture(m), &edit, &forget], Some(0)));
            area.add(&rule().margin(4.0));
        }
        area.add(&line(&[&button("Napravi svoj potpis", self.act(|me| me.make_mine(None)))], None));
        area
    }

    fn making_page(&self) -> Stack {
        let under = "Dodajte slova i poteze, pa ih prevlačenjem složite u svoj potpis.";
        let page = column(14.0, &[&title("Moj potpis", under)]);
        let bench = self.0.bench.borrow();
        let sheet = Sheet::new(self.0.bench.clone(), self.act(App::refresh), || ());
        #[cfg(test)]
        seen::add(seen::Kind::Field, || "Papir".into(), &sheet);
        let keep = primary("Sačuvaj potpis", self.act(App::keep_mine));
        keep.set_enabled(!bench.items.is_empty());
        let left = column(14.0, &[&sheet, &line(&[&keep, &button("Odustani", self.act(App::stop_making))], None)]);

        let letters = button("Slova", self.act(|me| {
            me.0.bench.borrow_mut().add(letters_of(""));
            me.refresh();
        }));
        let stroke = button("Potez", self.act(|me| {
            me.0.bench.borrow_mut().add(Kind::Line { line: Line::Arc, angle: 0.0 });
            me.refresh();
        }));
        let area = paper(&[&subtitle("Dodaj deo"), &line(&[&letters, &stroke], None).spacing(6.0)]);
        match bench.chosen.and_then(|n| bench.items.get(n)) {
            Some(item) => {
                area.add(&rule().margin(4.0));
                self.editor(&area, &self.0.bench, item);
            }
            None => area.add(&muted("Kliknite na deo da ga izmenite.")),
        }
        page.add(&line(&[&left, &wide(TOOLS, &area)], Some(0)).spacing(18.0).content_align(Align::Start));
        page
    }

    /// Opens a saved signature to change it, or starts a new one.
    fn make_mine(&self, n: Option<usize>) {
        self.0.desk.borrow_mut().let_go();
        let mut bench = self.0.bench.borrow_mut();
        let change = bench.change + 1;
        *bench = Desk { paper: Some(PAPER_SIZE), editing: n, change, ..Desk::default() };
        match n.and_then(|n| self.0.mine.borrow().get(n).cloned()) {
            Some(m) => bench.items.extend(m.parts.into_iter().map(|p| {
                let kind = match p.what {
                    What::Letters { text, hand } => {
                        Kind::Name { name: text, hand, ink: Ink::Blue, stroke: false, angle: p.angle }
                    }
                    What::Line(line) => Kind::Line { line, angle: p.angle },
                };
                Item { x: p.x, y: p.y, scale: p.scale, ..Item::new(kind) }
            })),
            None => {
                // The name to begin with, each word a part of its own.
                let name = self.signer().map(|s| words::person(&s.cert)).unwrap_or_default();
                for word in name.split_whitespace().take(3) {
                    bench.add(letters_of(word));
                }
                if bench.items.is_empty() {
                    bench.add(letters_of(""));
                }
            }
        }
        drop(bench);
        self.0.scroll.scroll_to_top();
        self.refresh();
    }

    fn keep_mine(&self) {
        let (parts, editing) = {
            let bench = self.0.bench.borrow();
            let part = |i: &Item| {
                let (what, angle) = match &i.kind {
                    Kind::Name { name, hand, angle, .. } => (What::Letters { text: name.clone(), hand: *hand }, *angle),
                    Kind::Line { line, angle } => (What::Line(*line), *angle),
                    _ => return None,
                };
                Some(Part { what, angle, x: i.x, y: i.y, scale: i.scale })
            };
            let shown = bench.items.iter().filter(|i| !i.look.is_blank());
            (shown.filter_map(part).collect::<Vec<_>>(), bench.editing)
        };
        if parts.is_empty() {
            return self.0.shared.toast("Potpis je prazan. Upišite slova ili dodajte potez", false);
        }
        let mut all = self.0.mine.borrow().clone();
        match editing.and_then(|n| all.get_mut(n)) {
            Some(m) => m.parts = parts,
            None => all.push(Mine { parts }),
        }
        if self.save_mine(all) {
            self.0.shared.toast("Potpis je sačuvan", true);
            self.stop_making();
        }
    }

    fn save_mine(&self, all: Vec<Mine>) -> bool {
        if let Err(e) = mine::save(&all) {
            self.0.shared.toast(words::error(&e), false);
            return false;
        }
        *self.0.mine.borrow_mut() = all;
        self.0.desk.borrow_mut().change += 1;
        true
    }

    fn stop_making(&self) {
        let mut bench = self.0.bench.borrow_mut();
        *bench = Desk { change: bench.change + 1, ..Desk::default() };
        drop(bench);
        self.refresh();
    }

    fn ask_forget(&self, n: usize) {
        let text = "Dokumenti koje ste već potpisali ostaju isti.";
        self.ask_first("Obrisati ovaj potpis?", text, "Obriši potpis", move |me| {
            let mut all = me.0.mine.borrow().clone();
            if n < all.len() {
                all.remove(n);
                me.save_mine(all);
            }
        });
    }

    fn add_mine(&self, n: usize) {
        let mine = self.0.mine.borrow().get(n).cloned();
        if let Some(mine) = mine {
            self.add(Kind::Mine { mine, ink: Ink::Blue });
        }
    }

    fn signing(&self, desk: &Desk, signers: &[Signer], busy: bool) -> Card {
        let area = paper(&[&subtitle("Potpisuje")]);
        let Some(who) = desk.signer(signers) else {
            area.add(&muted("Stavite u čitač ličnu kartu na kojoj je sertifikat za potpisivanje."));
            return area;
        };
        if desk.held.is_some() {
            area.add(&strong("Kliknite na stranu gde ide vaš potpis"));
            area.add(&muted("Posle toga birate gde se dokument čuva i unosite PIN."));
            area.add(&button("Odustani", self.act(|me| {
                me.0.desk.borrow_mut().let_go();
                me.refresh();
            })));
            return area;
        }
        if signers.len() > 1 {
            let names: Vec<_> = signers.iter().map(|s| words::person(&s.cert)).collect();
            let names: Vec<_> = names.iter().map(String::as_str).collect();
            let ids: Vec<_> = signers.iter().map(|s| s.cert.id.clone()).collect();
            let now = signers.iter().position(|s| s == who).unwrap_or(0);
            let me = self.on_pick(move |me, n| {
                let mut desk = me.0.desk.borrow_mut();
                desk.signer = ids.get(n).cloned();
                desk.change += 1;
            });
            area.add(&choice("Sertifikat", &names, now, me));
        } else {
            area.add(&strong(words::person(&who.cert)));
        }
        area.add(&muted(format!("Sertifikat važi do {}", day(who.cert.not_after))));
        if let Some(why) = who.against {
            area.add(&warning(why));
        }
        let go = primary("Potpiši dokument…", self.act(App::start_signing));
        go.set_enabled(who.against.is_none() && !busy);
        area.add(&gap(2.0));
        area.add(&go);
        area
    }

    fn on_pick(&self, f: impl Fn(&App, usize) + 'static) -> impl Fn(usize) + 'static {
        let me = Rc::downgrade(&self.0);
        move |n| {
            if let Some(me) = me.upgrade() {
                f(&App(me.clone()), n);
                // The list that was clicked is still in use.
                let refresh = App(me).act(App::refresh);
                after(Duration::ZERO, refresh);
            }
        }
    }

    // ---- What it does ----

    fn pick_document(&self) {
        let pick = rfd::FileDialog::new().set_title("Izaberite dokument").add_filter("PDF", &["pdf", "PDF"]).pick_file();
        if let Some(path) = pick {
            self.sign_file(path);
        }
    }

    /// Opens a document on the page for signing.
    pub fn sign_file(&self, path: PathBuf) {
        self.0.page.set(Page::Sign);
        let from = path.clone();
        let opening = aside(&self.0.shared, move || {
            Document::open(std::fs::read(from).map_err(|_| Problem::NotPdf)?)
        });
        let mut desk = self.0.desk.borrow_mut();
        desk.opening = Some((path, opening));
        desk.change += 1;
        drop(desk);
        self.refresh();
    }

    fn close_document(&self) {
        let mut desk = self.0.desk.borrow_mut();
        *desk = Desk { change: desk.change + 1, ..Desk::default() };
        drop(desk);
        self.refresh();
    }

    fn turn(&self, by: isize) {
        let mut desk = self.0.desk.borrow_mut();
        let Some(o) = &mut desk.open else { return };
        o.page = o.page.saturating_add_signed(by).min(o.document.pages.len() - 1);
        o.seen = None;
        desk.chosen = None;
        let size = desk.page_size();
        if let Some(held) = &mut desk.held {
            held.usual_size(size);
        }
        self.draw_page(&mut desk);
        drop(desk);
        self.refresh();
    }

    fn draw_page(&self, desk: &mut Desk) {
        let Some(o) = &desk.open else { return };
        let (document, page) = (o.document.clone(), o.page);
        // An older drawing still under way has nobody waiting for it now.
        desk.drawing = Some(aside(&self.0.shared, move || document.draw(page, PAGE_PIXELS)));
        desk.change += 1;
    }

    /// Takes what other threads opened and drew.
    pub(super) fn poll_desk(&self) {
        let mut desk = self.0.desk.borrow_mut();
        let opened = desk.opening.as_ref().and_then(|(_, rx)| news(rx));
        if let Some(r) = opened {
            let path = desk.opening.take().map(|(p, _)| p).unwrap_or_default();
            desk.change += 1;
            match r {
                Ok(document) => {
                    *desk = Desk { change: desk.change, signer: desk.signer.take(), ..Desk::default() };
                    desk.open = Some(Open { path, document, page: 0, seen: None });
                    self.draw_page(&mut desk);
                }
                Err(e) => self.0.shared.lock().toast = Some((words::problem(&e), false)),
            }
        }
        if let Some(r) = desk.drawing.as_ref().and_then(news) {
            desk.drawing = None;
            match (r, &mut desk.open) {
                (Ok(p), Some(o)) => o.seen = Some(bitmap(p)),
                (Err(_), Some(_)) => {
                    let text = "Ova strana ne može da se prikaže, ali dokument i dalje može da se potpiše";
                    self.0.shared.lock().toast = Some((text.into(), false));
                }
                _ => {}
            }
            request_frame();
        }
    }

    fn signer(&self) -> Option<Signer> {
        let all = Signer::all(&self.0.shared.lock());
        self.0.desk.borrow().signer(&all).cloned()
    }

    fn add(&self, kind: Kind) {
        let mut desk = self.0.desk.borrow_mut();
        // Another signature takes the place of the one that follows the mouse.
        if desk.held.is_some() && kind.signs() {
            desk.hold(kind);
        } else {
            desk.add(kind);
        }
        drop(desk);
        self.refresh();
    }

    fn add_name(&self) {
        self.add(self.name());
    }

    fn name(&self) -> Kind {
        let name = self.signer().map(|s| words::person(&s.cert)).unwrap_or_default();
        Kind::Name { name, hand: Hand::Formal, ink: Ink::Blue, stroke: false, angle: 0.0 }
    }

    fn add_text(&self) {
        let who = self.signer().map(|s| words::person(&s.cert)).unwrap_or_default();
        let now = chrono::Local::now().format("%-d.%-m.%Y. u %H:%M");
        self.add(Kind::Text { text: format!("Elektronski potpis:\n{who}\n{now}"), ink: Ink::Black });
    }

    fn pick_picture(&self) {
        let kinds = ["png", "jpg", "jpeg", "PNG", "JPG", "JPEG"];
        let pick = rfd::FileDialog::new().set_title("Izaberite sliku potpisa").add_filter("Slika", &kinds).pick_file();
        if let Some(path) = pick {
            self.add_picture(&path);
        }
    }

    pub(super) fn add_picture(&self, path: &Path) {
        let read = std::fs::read(path).map_err(|_| Problem::NotPicture).and_then(|b| look::open_picture(&b));
        match read {
            // A picture that already has clear parts has no paper to take away.
            Ok(from) => self.add(Kind::Picture { without_paper: !from.color().has_alpha(), from }),
            Err(e) => self.0.shared.toast(words::problem(&e), false),
        }
    }

    /// A document is signed only with a signature to see. If no page has one,
    /// the signature follows the mouse until the person clicks where it goes.
    fn start_signing(&self) {
        if self.0.desk.borrow().has_signature() {
            return self.pick_target();
        }
        // The one made last is the one they want.
        let mine = self.0.mine.borrow().last().cloned();
        let kind = mine.map_or_else(|| self.name(), |mine| Kind::Mine { mine, ink: Ink::Blue });
        self.0.desk.borrow_mut().hold(kind);
        self.refresh();
    }

    /// The signature is where the person wants it: goes on with the signing.
    fn stamped(&self) {
        self.refresh();
        if self.signer().is_some_and(|s| s.against.is_none()) {
            // It is seen on the page before the next window covers it.
            after(Duration::from_millis(150), self.act(App::pick_target));
        }
    }

    fn pick_target(&self) {
        let Some(from) = self.0.desk.borrow().open.as_ref().map(|o| o.path.clone()) else { return };
        let name = format!("{}-potpisan.pdf", from.file_stem().unwrap_or_default().to_string_lossy());
        if cfg!(test) {
            return self.sign_to(from.with_file_name(name));
        }
        let mut pick = rfd::FileDialog::new().set_title("Sačuvaj potpisan dokument").set_file_name(name);
        if let Some(folder) = from.parent().filter(|f| f.is_dir()) {
            pick = pick.set_directory(folder);
        }
        if let Some(to) = pick.save_file() {
            self.sign_to(to);
        }
    }

    /// Asks for the PIN, then signs and saves the document here.
    pub(super) fn sign_to(&self, to: PathBuf) {
        if let Some(s) = self.signer() {
            self.ask_pin(&s.reader, Work::SignDocument { cert: Box::new(s.cert), to });
        }
    }

    pub(super) fn sign_document(&self, reader: String, cert: CertInfo, to: PathBuf, pin: Zeroizing<String>) {
        let (document, stamps, name) = {
            let mut desk = self.0.desk.borrow_mut();
            desk.target = Some(to.clone());
            let Some(o) = &desk.open else { return };
            let name = o.path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            (o.document.clone(), desk.stamps(), name)
        };
        self.run(format!("Potpisan dokument {name}"), App::document_signed, move || {
            let key = |digest: &[u8]| {
                readers::sign_digest(&reader, &cert.der, &pin, Algorithm::Pkcs1(Hash::Sha256), digest)
            };
            let who = words::person(&cert);
            let made = bridge_documents::sign(&document, &stamps, &cert, &who, chrono::Local::now(), key);
            save(&to, &made.map_err(|e| words::problem(&e))?).map_err(|e| format!("Čuvanje nije uspelo: {e}"))
        });
    }

    fn document_signed(&self) {
        let mut desk = self.0.desk.borrow_mut();
        *desk = Desk { change: desk.change + 1, saved: desk.target.take(), ..Desk::default() };
    }

    pub(super) fn show_file(&self, path: &Path) {
        let program = if cfg!(windows) {
            "explorer"
        } else if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        match std::process::Command::new(program).arg(path).spawn() {
            Ok(mut c) => drop(std::thread::spawn(move || c.wait())),
            Err(e) => self.0.shared.toast(format!("Otvaranje nije uspelo: {e}"), false),
        }
    }

    /// Where an item is and how big, in points.
    #[cfg(test)]
    pub(super) fn item(&self, n: usize) -> ((f32, f32), (f32, f32)) {
        let desk = self.0.desk.borrow();
        ((desk.items[n].x, desk.items[n].y), desk.items[n].size())
    }

    /// The words of everything on the pages.
    #[cfg(test)]
    pub(super) fn item_words(&self) -> Vec<String> {
        self.0.desk.borrow().items.iter().map(|i| i.kind.words()).collect()
    }

    /// Opens the page for one's own signature with something on it, for a picture.
    pub(super) fn make_for_picture(&self) {
        self.make_mine(None);
        let mut bench = self.0.bench.borrow_mut();
        bench.items.clear();
        for (text, hand, x, y, scale) in [("A", Hand::Wide, 40.0, 24.0, 1.7), ("Marković", Hand::Quick, 120.0, 48.0, 1.3)] {
            let kind = Kind::Name { name: text.into(), hand, ink: Ink::Blue, stroke: false, angle: 6.0 };
            bench.items.push(Item { x, y, scale, ..Item::new(kind) });
        }
        let kind = Kind::Line { line: Line::Loop, angle: 4.0 };
        bench.items.push(Item { x: 120.0, y: 105.0, scale: 1.3, ..Item::new(kind) });
        bench.chosen = Some(1);
        bench.change += 1;
    }

    /// Puts a document and one of each kind on it, for a picture of the page.
    pub(super) fn fill_for_picture(&self, path: &Path) {
        self.sign_file(path.to_owned());
        while self.0.desk.borrow().opening.is_some() || self.0.desk.borrow().drawing.is_some() {
            std::thread::sleep(Duration::from_millis(10));
            self.poll_desk();
        }
        if self.0.desk.borrow().open.is_some() {
            self.add_text();
            self.add_name();
        }
    }
}

impl Desk {
    fn signer<'a>(&self, all: &'a [Signer]) -> Option<&'a Signer> {
        let picked = all.iter().find(|s| Some(&s.cert.id) == self.signer.as_ref());
        // Without a choice, one that can sign.
        picked.or_else(|| all.iter().find(|s| s.against.is_none())).or(all.first())
    }
}

fn letters_of(text: &str) -> Kind {
    Kind::Name { name: text.into(), hand: Hand::Quick, ink: Ink::Blue, stroke: false, angle: 0.0 }
}

/// Writes beside the place first, so that a half-written file never takes the
/// place of a good one.
fn save(to: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut name = std::ffi::OsString::from(".");
    name.push(to.file_name().unwrap_or_default());
    name.push(".novo");
    let beside = to.with_file_name(name);
    let done = std::fs::write(&beside, data).and_then(|()| std::fs::rename(&beside, to));
    if done.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    done
}

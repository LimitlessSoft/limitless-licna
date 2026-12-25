//! Colours and the few shared building blocks of the window.

use limitless_ui::prelude::{
    set_theme, Action, Align, Arc, Axis, Button, ButtonVariant, Canvas, Children, Color, Constraints, Container,
    ControlSize, Input, Key, Label, Point, Rect, Separator, Size, Sizing, Stack, Switch, Text, Theme, Widget,
    WidgetBase, WindowStyle,
};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub const INK: Color = Color::rgb(0x16231F);
pub const MUTED: Color = Color::rgb(0x566660);
pub const LINE: Color = Color::rgb(0xDAE1DD);
pub const PAGE: Color = Color::rgb(0xF2F5F3);
pub const PAPER: Color = Color::rgb(0xFFFFFF);
pub const SIDE: Color = Color::rgb(0x122E28);
pub const SIDE_TEXT: Color = Color::rgb(0xC3D5CE);
pub const ACCENT: Color = Color::rgb(0x0E6B59);
pub const ACCENT_SOFT: Color = Color::rgb(0xE0F0EB);
pub const WARN: Color = Color::rgb(0x854D00);
pub const WARN_SOFT: Color = Color::rgb(0xFCF1DC);
pub const BAD: Color = Color::rgb(0xA32E25);
pub const BAD_SOFT: Color = Color::rgb(0xFBE9E6);
pub const QUIET: Color = Color::rgb(0xE9EEEB);

pub fn apply() {
    // Edges of buttons and text boxes; also behind a button under the pointer.
    let edge = Color::rgb(0xB4C1BB);
    set_theme(Theme {
        background: PAGE,
        surface: PAPER,
        border: edge,
        hover: Color::rgb(0xA0B0A8),
        accent: ACCENT,
        accent_hover: Color::rgb(0x11806B),
        accent_pressed: Color::rgb(0x0A5042),
        on_accent: PAPER,
        button: ACCENT_SOFT,
        button_hover: Color::rgb(0xCBE4DC),
        button_pressed: Color::rgb(0xB9DFD4),
        on_button: INK,
        text: INK,
        text_dim: MUTED,
        switch_on: ACCENT,
        switch_on_hover: Color::rgb(0x11806B),
        switch_knob_on: PAPER,
        window: WindowStyle::from_colors(PAPER, INK, ACCENT_SOFT, LINE),
        font_size: 15.0,
        ..Theme::dark()
    });
}

/// Widgets under each other, over the whole width.
pub fn column(gap: f32, list: &[&dyn Widget]) -> Stack {
    let s = Stack::vertical().spacing(gap).width(Sizing::Fill);
    list.iter().for_each(|w| s.add(*w));
    s
}

/// Widgets beside each other. The one at `grows` takes the room that is left.
pub fn line(list: &[&dyn Widget], grows: Option<usize>) -> Stack {
    let s = Stack::horizontal().spacing(10.0).width(Sizing::Fill).content_align(Align::Center);
    list.iter().for_each(|w| s.add(*w));
    if let Some(i) = grows {
        s.set_grow(list[i], 1.0);
    }
    s
}

pub fn gap(height: f32) -> Area {
    Area::new().padding(0.0, height / 2.0)
}

pub fn rule() -> Separator {
    Separator::new(Axis::Horizontal).color(LINE)
}

/// A box with one widget in it.
#[derive(Clone)]
pub struct Area(Rc<AreaInner>);

struct AreaInner {
    base: WidgetBase,
    children: Children,
    fill: Cell<Option<Color>>,
    edge: Cell<Option<Color>>,
    radius: Cell<f32>,
    pad: Cell<(f32, f32)>,
    /// As wide as it may be, up to this. Otherwise as wide as what's in it.
    width: Cell<Option<f32>>,
}

impl Area {
    pub fn new() -> Self {
        Area(Rc::new(AreaInner {
            base: WidgetBase::default(),
            children: Children::default(),
            fill: Cell::new(None),
            edge: Cell::new(None),
            radius: Cell::new(0.0),
            pad: Cell::new((0.0, 0.0)),
            width: Cell::new(None),
        }))
    }

    pub fn with(self, child: &dyn Widget) -> Self {
        self.clear();
        self.add(child);
        self
    }

    pub fn fill(self, c: Color) -> Self {
        self.0.fill.set(Some(c));
        self
    }

    pub fn edge(self, c: Color) -> Self {
        self.0.edge.set(Some(c));
        self
    }

    pub fn radius(self, r: f32) -> Self {
        self.0.radius.set(r);
        self
    }

    pub fn padding(self, x: f32, y: f32) -> Self {
        self.0.pad.set((x, y));
        self
    }

    pub fn wide(self, most: f32) -> Self {
        self.0.width.set(Some(most));
        self
    }
}

impl Widget for Area {
    fn base(&self) -> &WidgetBase {
        &self.0.base
    }

    fn layout(&self, text: &Text, origin: Point, c: Constraints) -> Size {
        let (px, py) = self.0.pad.get();
        let most = self.0.width.get().map_or(c.max.w, |w| w.min(c.max.w));
        let inner = Size::new((most - 2.0 * px).max(0.0), (c.max.h - 2.0 * py).max(0.0));
        let least = if self.0.width.get().is_some() { inner.w } else { 0.0 };
        let mut content = Size::default();
        self.0.children.for_each(|w| {
            let limits = Constraints { min: Size::new(least, 0.0), max: inner };
            let s = w.layout(text, Point::new(origin.x + px, origin.y + py), limits);
            content = Size::new(content.w.max(s.w), content.h.max(s.h));
        });
        let w = if self.0.width.get().is_some() { most } else { content.w + 2.0 * px };
        let size = c.constrain(Size::new(w, content.h + 2.0 * py));
        self.0.base.set_rect(Rect::new(origin, size));
        size
    }

    fn paint(&self, canvas: &mut Canvas, input: &Input) {
        let (r, radius) = (self.rect(), self.0.radius.get());
        if let Some(c) = self.0.fill.get() {
            canvas.fill_rounded_rect(r, radius, c);
        }
        if let Some(c) = self.0.edge.get() {
            canvas.stroke_rounded_rect(r, radius, 1.0, c);
        }
        self.0.children.paint(canvas, input);
    }

    fn click(&self, press: Point, release: Point, out: &mut Vec<Action>) {
        self.0.children.click(press, release, out);
    }

    fn as_container(&self) -> Option<&dyn Container> {
        Some(self)
    }
}

impl Container for Area {
    fn children(&self) -> &Children {
        &self.0.children
    }
}

thread_local! {
    /// Buttons and switches made since `take_controls`, by name.
    static CONTROLS: RefCell<Vec<(String, Box<dyn Widget>)>> = const { RefCell::new(Vec::new()) };
}

/// The buttons and switches made since this was last called.
pub fn take_controls() -> Vec<(String, Box<dyn Widget>)> {
    CONTROLS.with(|c| c.take())
}

fn control(name: &str, w: &dyn Widget) {
    CONTROLS.with(|c| c.borrow_mut().push((name.to_owned(), w.clone_box())));
    #[cfg(test)]
    {
        let name = name.to_owned();
        seen::add(seen::Kind::Control, move || name.clone(), w);
    }
}

fn pressable(text: &str, look: ButtonVariant, f: impl Fn() + 'static) -> Button {
    let b = Button::new(text).variant(look);
    b.on_click(move |_| f());
    control(text, &b);
    b
}

pub fn button(text: &str, f: impl Fn() + 'static) -> Button {
    pressable(text, ButtonVariant::Outline, f)
}

pub fn primary(text: &str, f: impl Fn() + 'static) -> Button {
    pressable(text, ButtonVariant::Primary, f)
}

pub fn danger(text: &str, f: impl Fn() + 'static) -> Button {
    pressable(text, ButtonVariant::Danger, f)
}

/// An on/off switch with its explanation beside it.
pub fn switch(on: bool, name: &str, under: &str, f: impl Fn(bool) + 'static) -> Stack {
    let s = Switch::new("").on(on).size(ControlSize::Large);
    s.on_change(move |_, on| f(on));
    control(name, &s);
    line(&[&s, &column(2.0, &[&strong(name), &muted(under)])], Some(1))
}

pub fn label(text: impl Into<String>) -> Label {
    let l = Label::new(text).wrap(true);
    #[cfg(test)]
    {
        let me = l.clone();
        seen::add(seen::Kind::Text, move || me.text(), &l);
    }
    l
}

pub fn strong(text: impl Into<String>) -> Label {
    label(text).bold(true)
}

pub fn muted(text: impl Into<String>) -> Label {
    label(text).color(MUTED)
}

pub fn title(text: &str, under: &str) -> Stack {
    column(6.0, &[&strong(text).size(25.0), &muted(under), &gap(6.0)])
}

pub fn subtitle(text: &str) -> Label {
    strong(text).size(17.0)
}

/// A small tag, always exactly as big as its text needs.
pub fn chip(text: &str, fg: Color, bg: Color) -> Area {
    Area::new().fill(bg).radius(13.0).padding(9.0, 4.0).with(&label(text).wrap(false).size(13.0).color(fg))
}

pub fn paper(list: &[&dyn Widget]) -> (Area, Stack) {
    let s = column(8.0, list);
    (Area::new().fill(PAPER).edge(LINE).radius(12.0).padding(20.0, 20.0).wide(f32::INFINITY).with(&s), s)
}

/// A coloured message. The label is its text.
pub fn note(fg: Color, bg: Color, text: &str) -> (Area, Label) {
    let l = label(text).color(fg);
    (Area::new().fill(bg).radius(8.0).padding(12.0, 9.0).wide(f32::INFINITY).with(&l), l)
}

pub fn code(text: &str) -> Area {
    let l = label(text).size(14.0).selectable(true);
    Area::new().fill(QUIET).radius(8.0).padding(12.0, 9.0).wide(f32::INFINITY).with(&l)
}

/// A name with something about it below, each cut off where the room ends.
pub fn two_lines(top: &str, under: &str) -> Stack {
    let short = |l: Label| l.wrap(false).ellipsis(true);
    column(2.0, &[&short(strong(top)), &short(muted(under).size(13.5))])
}

/// A page's entry in the dark column at the left.
#[derive(Clone)]
pub struct NavItem(Rc<NavInner>);

struct NavInner {
    base: WidgetBase,
    text: &'static str,
    on: Cell<bool>,
    go: Box<dyn Fn()>,
}

impl NavItem {
    pub fn new(text: &'static str, go: impl Fn() + 'static) -> Self {
        let me =
            NavItem(Rc::new(NavInner { base: WidgetBase::default(), text, on: Cell::new(false), go: Box::new(go) }));
        #[cfg(test)]
        seen::add(seen::Kind::Control, || text.to_owned(), &me);
        me
    }

    pub fn set_on(&self, on: bool) {
        self.0.on.set(on);
    }
}

impl Widget for NavItem {
    fn base(&self) -> &WidgetBase {
        &self.0.base
    }

    fn layout(&self, _: &Text, origin: Point, c: Constraints) -> Size {
        let size = c.constrain(Size::new(c.max.w, 40.0));
        self.0.base.set_rect(Rect::new(origin, size));
        size
    }

    fn paint(&self, canvas: &mut Canvas, input: &Input) {
        let r = self.rect();
        let on = self.0.on.get();
        let over = input.mouse.is_some_and(|p| r.contains(p));
        if on {
            canvas.fill_rounded_rect(r, 8.0, Color::rgb(0x214E44));
        } else if over || self.has_focus() {
            canvas.fill_rounded_rect(r, 8.0, Color::rgb(0x1A3E36));
        }
        if self.has_focus() {
            canvas.stroke_rounded_rect(r, 8.0, 1.0, SIDE_TEXT);
        }
        let font = 15.5;
        let y = r.y + (r.h - canvas.text().line_height(font)) / 2.0;
        canvas.draw_text(self.0.text, Point::new(r.x + 14.0, y), font, if on { PAPER } else { SIDE_TEXT });
    }

    fn click(&self, press: Point, release: Point, out: &mut Vec<Action>) {
        let r = self.rect();
        if r.contains(press) && r.contains(release) {
            let me = self.clone();
            out.push(Box::new(move || (me.0.go)()));
        }
    }

    fn key(&self, key: &Key) -> bool {
        let press = *key == Key::Enter || *key == Key::Text(" ".into());
        if press {
            (self.0.go)();
        }
        press
    }

    fn focusable(&self) -> bool {
        true
    }
}

/// A coloured dot.
#[derive(Clone)]
pub struct Dot(Rc<(WidgetBase, Cell<Color>)>);

impl Dot {
    pub fn new() -> Self {
        Dot(Rc::new((WidgetBase::default(), Cell::new(SIDE_TEXT))))
    }

    pub fn set(&self, c: Color) {
        self.0 .1.set(c);
    }
}

impl Widget for Dot {
    fn base(&self) -> &WidgetBase {
        &self.0 .0
    }

    fn layout(&self, _: &Text, origin: Point, c: Constraints) -> Size {
        let size = c.constrain(Size::new(10.0, 10.0));
        self.0 .0.set_rect(Rect::new(origin, size));
        size
    }

    fn paint(&self, canvas: &mut Canvas, _: &Input) {
        let r = self.rect();
        canvas.fill_circle(Point::new(r.x + r.w / 2.0, r.y + r.h / 2.0), 5.0, self.0 .1.get());
    }
}

fn place(x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::new(Point::new(x, y), Size::new(w, h))
}

fn chip_drawing(c: &mut Canvas, r: Rect) {
    c.fill_rounded_rect(r, r.h * 0.16, Color::rgb(0xE3C479));
    let (ink, w) = (Color::rgb(0xA5863E), (r.h * 0.05).max(1.0));
    let arm = r.w * 0.32;
    for f in [0.33, 0.67] {
        let y = r.y + r.h * f;
        c.stroke_line(Point::new(r.x, y), Point::new(r.x + arm, y), w, ink);
        c.stroke_line(Point::new(r.x + r.w - arm, y), Point::new(r.x + r.w, y), w, ink);
    }
    c.stroke_rounded_rect(place(r.x + arm, r.y + r.h * 0.2, r.w - 2.0 * arm, r.h * 0.6), 2.0, w, ink);
}

/// A neutral drawing of an ID card, not a copy of any real one.
#[derive(Clone)]
pub struct CardPicture(Rc<(WidgetBase, Option<Label>)>);

impl CardPicture {
    pub fn new(name: &str) -> Self {
        let l = Label::new(name).size(14.5).color(PAPER).wrap(true).max_lines(2);
        CardPicture(Rc::new((WidgetBase::default(), Some(l))))
    }

    /// The small one beside the program's name.
    pub fn small() -> Self {
        CardPicture(Rc::new((WidgetBase::default(), None)))
    }
}

impl Widget for CardPicture {
    fn base(&self) -> &WidgetBase {
        &self.0 .0
    }

    fn layout(&self, text: &Text, origin: Point, _: Constraints) -> Size {
        let Some(name) = &self.0 .1 else {
            let size = Size::new(34.0, 24.0);
            self.0 .0.set_rect(Rect::new(origin, size));
            return size;
        };
        let size = Size::new(236.0, 148.0);
        self.0 .0.set_rect(Rect::new(origin, size));
        // Measured first, then put at the bottom.
        let limits = Constraints::loose(Size::new(size.w - 40.0, size.h));
        let h = name.layout(text, origin, limits).h;
        name.layout(text, Point::new(origin.x + 20.0, origin.y + size.h - 16.0 - h), limits);
        size
    }

    fn paint(&self, c: &mut Canvas, input: &Input) {
        let r = self.rect();
        let Some(name) = &self.0 .1 else {
            c.fill_rounded_rect(r, 5.0, Color::rgb(0xD9ECE5));
            return chip_drawing(c, place(r.x + 5.0, r.y + 7.0, 12.0, 10.0));
        };
        c.fill_rounded_rect(r, 12.0, Color::rgb(0x145B4D));
        c.with_clip(r.inset(1.0), |c| {
            for i in 0..3 {
                let middle = Point::new(r.x + r.w - 14.0, r.y + 22.0);
                c.fill_arc(Arc::ring(middle, 30.0 + i as f32 * 24.0, 8.0), Color::rgb(0x1B695A));
            }
        });
        chip_drawing(c, place(r.x + 20.0, r.y + 42.0, 38.0, 30.0));
        c.draw_text("ID CARD", Point::new(r.x + 20.0, r.y + 16.0), 12.0, Color::rgb(0xECF2EF));
        name.paint(c, input);
    }
}

/// What the window's parts are called, for tests that look for them.
#[cfg(test)]
pub mod seen {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum Kind {
        Control,
        Field,
        Text,
    }

    pub struct Seen {
        pub kind: Kind,
        pub name: Box<dyn Fn() -> String>,
        pub widget: Box<dyn Widget>,
    }

    thread_local! {
        pub static ALL: RefCell<Vec<Seen>> = const { RefCell::new(Vec::new()) };
    }

    pub fn add(kind: Kind, name: impl Fn() -> String + 'static, w: &dyn Widget) {
        ALL.with(|a| a.borrow_mut().push(Seen { kind, name: Box::new(name), widget: w.clone_box() }));
    }
}

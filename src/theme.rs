//! Colours and the few shared building blocks of the window.

use limitless_ui::prelude::{
    set_theme, Alert, AlertKind, Align, Arc, Axis, Badge, Button, ButtonVariant, Canvas, Card, Color, Container,
    ControlSize, Drawing, Label, NavColors, Panel, Point, Rect, Separator, Size, Sizing, Stack, Switch, Theme, Widget,
    WindowStyle,
};
use std::cell::RefCell;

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

/// The page names in the dark column at the left.
pub const NAV: NavColors = NavColors {
    text: SIDE_TEXT,
    hover: Color::rgb(0x1A3E36),
    selected: Color::rgb(0x214E44),
    selected_text: PAPER,
};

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

/// Nothing, this tall.
pub fn gap(height: f32) -> Stack {
    Stack::vertical().height(Sizing::Fixed(height))
}

/// A widget in a space of this width.
pub fn wide(width: f32, w: &dyn Widget) -> Stack {
    let s = Stack::vertical().width(Sizing::Fixed(width));
    s.add(w);
    s
}

pub fn rule() -> Separator {
    Separator::new(Axis::Horizontal).color(LINE)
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

/// A small tag.
pub fn chip(text: &str, fg: Color, bg: Color) -> Badge {
    let b = Badge::new(text).color(fg).background(bg);
    #[cfg(test)]
    {
        let me = b.clone();
        seen::add(seen::Kind::Text, move || me.text(), &b);
    }
    b
}

/// A box without edges, over the whole width.
pub fn tinted(back: Color, w: &dyn Widget) -> Card {
    let c = Card::new().background(back).border(false).shadow(false).radius(8.0).padding(12.0);
    let c = c.width(Sizing::Fill).fill_body(true);
    c.add(w);
    c
}

/// A white box with a list of widgets. More can be added to it.
pub fn paper(list: &[&dyn Widget]) -> Card {
    let c = Card::new().border_color(LINE).shadow(false).radius(12.0).padding(20.0).spacing(8.0).width(Sizing::Fill);
    list.iter().for_each(|w| c.add(*w));
    c
}

fn message(kind: AlertKind, text: &str) -> Alert {
    let a = Alert::new(text).kind(kind).width(Sizing::Fill);
    #[cfg(test)]
    {
        let me = a.clone();
        seen::add(seen::Kind::Text, move || me.message(), &a);
    }
    a
}

pub fn warning(text: &str) -> Alert {
    message(AlertKind::Warning, text)
}

pub fn problem(text: &str) -> Alert {
    message(AlertKind::Error, text)
}

/// Text to copy. It can be selected too.
pub fn code(text: &str) -> Card {
    tinted(QUIET, &label(text).size(14.0).selectable(true))
}

/// A name with something about it below, each cut off where the room ends.
pub fn two_lines(top: &str, under: &str) -> Stack {
    let short = |l: Label| l.wrap(false).ellipsis(true);
    column(2.0, &[&short(strong(top)), &short(muted(under).size(13.5))])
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

/// A neutral drawing of an ID card with this name on it, not a copy of any
/// real one.
pub fn card_picture(name: &str) -> Stack {
    const SIZE: (f32, f32) = (236.0, 148.0);
    let picture = Drawing::new(SIZE.0, SIZE.1, |c, r| {
        c.fill_rounded_rect(r, 12.0, Color::rgb(0x145B4D));
        c.with_clip(r.inset(1.0), |c| {
            for i in 0..3 {
                let middle = Point::new(r.x + r.w - 14.0, r.y + 22.0);
                c.fill_arc(Arc::ring(middle, 30.0 + i as f32 * 24.0, 8.0), Color::rgb(0x1B695A));
            }
        });
        chip_drawing(c, place(r.x + 20.0, r.y + 42.0, 38.0, 30.0));
        c.draw_text("LIČNA KARTA", Point::new(r.x + 20.0, r.y + 16.0), 12.0, Color::rgb(0xECF2EF));
    });
    // The name grows upwards from the bottom left.
    let name = Label::new(name).size(14.5).color(PAPER).wrap(true).max_lines(2);
    let below = Stack::vertical().width(Sizing::Fixed(SIZE.0)).height(Sizing::Fixed(SIZE.1)).padding(20.0);
    let below = below.main_align(Align::End);
    below.add(&name);
    let both = Panel::new();
    both.add(&picture);
    both.add(&below);
    let s = Stack::vertical().width(Sizing::Fixed(SIZE.0)).height(Sizing::Fixed(SIZE.1));
    s.add(&both);
    s
}

/// The small one beside the program's name.
pub fn small_card() -> Drawing {
    Drawing::new(34.0, 24.0, |c, r| {
        c.fill_rounded_rect(r, 5.0, Color::rgb(0xD9ECE5));
        chip_drawing(c, place(r.x + 5.0, r.y + 7.0, 12.0, 10.0));
    })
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

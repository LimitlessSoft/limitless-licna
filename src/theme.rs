//! Colours and the few shared building blocks of the window.

use eframe::egui::{self, *};

pub const INK: Color32 = Color32::from_rgb(0x16, 0x23, 0x1F);
pub const MUTED: Color32 = Color32::from_rgb(0x56, 0x66, 0x60);
pub const LINE: Color32 = Color32::from_rgb(0xDA, 0xE1, 0xDD);
pub const PAGE: Color32 = Color32::from_rgb(0xF2, 0xF5, 0xF3);
pub const PAPER: Color32 = Color32::WHITE;
pub const SIDE: Color32 = Color32::from_rgb(0x12, 0x2E, 0x28);
pub const SIDE_TEXT: Color32 = Color32::from_rgb(0xC3, 0xD5, 0xCE);
pub const ACCENT: Color32 = Color32::from_rgb(0x0E, 0x6B, 0x59);
pub const ACCENT_SOFT: Color32 = Color32::from_rgb(0xE0, 0xF0, 0xEB);
pub const WARN: Color32 = Color32::from_rgb(0x85, 0x4D, 0x00);
pub const WARN_SOFT: Color32 = Color32::from_rgb(0xFC, 0xF1, 0xDC);
pub const BAD: Color32 = Color32::from_rgb(0xA3, 0x2E, 0x25);
pub const BAD_SOFT: Color32 = Color32::from_rgb(0xFB, 0xE9, 0xE6);
pub const QUIET: Color32 = Color32::from_rgb(0xE9, 0xEE, 0xEB);

pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(Theme::Light);
    ctx.all_styles_mut(|s| {
        use FontFamily::{Monospace, Proportional};
        s.text_styles = [
            (TextStyle::Heading, FontId::new(25.0, Proportional)),
            (TextStyle::Body, FontId::new(15.0, Proportional)),
            (TextStyle::Button, FontId::new(15.0, Proportional)),
            (TextStyle::Small, FontId::new(13.0, Proportional)),
            (TextStyle::Monospace, FontId::new(13.5, Monospace)),
        ]
        .into();
        s.spacing.item_spacing = vec2(10.0, 8.0);
        s.spacing.button_padding = vec2(14.0, 8.0);
        s.spacing.interact_size.y = 34.0;
        s.interaction.selectable_labels = false;
        let v = &mut s.visuals;
        v.override_text_color = Some(INK);
        v.weak_text_color = Some(MUTED);
        v.panel_fill = PAGE;
        v.window_fill = PAPER;
        v.window_stroke = Stroke::new(1.0, LINE);
        v.window_corner_radius = CornerRadius::same(14);
        v.extreme_bg_color = PAPER;
        v.text_edit_bg_color = Some(PAPER);
        v.selection.bg_fill = Color32::from_rgb(0xB9, 0xDF, 0xD4);
        v.selection.stroke = Stroke::new(1.5, ACCENT);
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
            &mut v.widgets.noninteractive,
        ] {
            w.corner_radius = CornerRadius::same(8);
            w.expansion = 0.0;
            w.bg_stroke = Stroke::new(1.0, LINE);
        }
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0xB4, 0xC1, 0xBB));
        v.widgets.inactive.weak_bg_fill = PAPER;
        v.widgets.hovered.weak_bg_fill = ACCENT_SOFT;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
        v.widgets.active.weak_bg_fill = Color32::from_rgb(0xCB, 0xE4, 0xDC);
        v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    });
}

fn filled(ui: &mut Ui, on: bool, text: &str, fill: Color32) -> Response {
    let b = Button::new(RichText::new(text).color(PAPER).strong())
        .fill(fill)
        .stroke(Stroke::NONE);
    ui.add_enabled(on, b)
}

pub fn primary(ui: &mut Ui, on: bool, text: &str) -> Response {
    filled(ui, on, text, ACCENT)
}

pub fn danger(ui: &mut Ui, on: bool, text: &str) -> Response {
    filled(ui, on, text, BAD)
}

/// A small tag, always exactly as big as its text needs.
pub fn chip(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    let g = ui.painter().layout_no_wrap(text.to_owned(), FontId::proportional(13.0), fg);
    let (rect, r) = ui.allocate_exact_size(g.size() + vec2(18.0, 8.0), Sense::hover());
    r.widget_info(|| WidgetInfo::labeled(Role::Label, true, text));
    ui.painter().rect_filled(rect, rect.height() / 2.0, bg);
    ui.painter().galley(rect.min + vec2(9.0, 4.0), g, fg);
}

pub fn paper<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(PAPER)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn note(ui: &mut Ui, fg: Color32, bg: Color32, text: &str) {
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).color(fg));
        });
}

pub fn muted(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.label(RichText::new(text).color(MUTED))
}

pub fn title(ui: &mut Ui, text: &str, under: &str) {
    ui.heading(RichText::new(text).strong());
    muted(ui, under);
    ui.add_space(10.0);
}

pub fn subtitle(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(17.0).strong());
}

pub fn code(ui: &mut Ui, text: &str) {
    Frame::new()
        .fill(QUIET)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.add(Label::new(RichText::new(text).monospace()).wrap().selectable(true))
        });
}

/// A labelled on/off switch. True when it was clicked.
pub fn switch(ui: &mut Ui, on: bool, label: &str) -> bool {
    let (rect, r) = ui.allocate_exact_size(vec2(44.0, 24.0), Sense::click());
    r.widget_info(|| WidgetInfo::selected(Role::Switch, true, on, label));
    let t = ui.ctx().animate_bool(r.id, on);
    let track = if on { ACCENT } else { Color32::from_rgb(0x8C, 0x9B, 0x95) };
    ui.painter().rect_filled(rect, 12.0, track);
    let x = egui::lerp(rect.left() + 12.0..=rect.right() - 12.0, t);
    ui.painter().circle_filled(pos2(x, rect.center().y), 9.0, PAPER);
    if r.has_focus() {
        ui.painter()
            .rect_stroke(rect.expand(3.0), 14.0, Stroke::new(2.0, ACCENT), StrokeKind::Outside);
    }
    r.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

fn chip_drawing(p: &Painter, r: Rect) {
    p.rect_filled(r, r.height() * 0.16, Color32::from_rgb(0xE3, 0xC4, 0x79));
    let s = Stroke::new((r.height() * 0.05).max(1.0), Color32::from_rgb(0xA5, 0x86, 0x3E));
    let arm = r.width() * 0.32;
    for f in [0.33, 0.67] {
        let y = egui::lerp(r.top()..=r.bottom(), f);
        p.line_segment([pos2(r.left(), y), pos2(r.left() + arm, y)], s);
        p.line_segment([pos2(r.right() - arm, y), pos2(r.right(), y)], s);
    }
    p.rect_stroke(r.shrink2(vec2(arm, r.height() * 0.2)), 2.0, s, StrokeKind::Middle);
}

pub fn mini_card(p: &Painter, r: Rect) {
    p.rect_filled(r, 5.0, Color32::from_rgb(0xD9, 0xEC, 0xE5));
    chip_drawing(p, Rect::from_min_size(r.min + vec2(5.0, 7.0), vec2(12.0, 10.0)));
}

/// A neutral drawing of an ID card, not a copy of any real one.
pub fn card_picture(p: &Painter, r: Rect, name: &str) {
    let (base, band) = (Color32::from_rgb(0x14, 0x5B, 0x4D), Color32::from_rgb(0x1B, 0x69, 0x5A));
    p.rect_filled(r, 12.0, base);
    let clipped = p.with_clip_rect(r.shrink(1.0));
    for i in 0..3 {
        clipped.circle_stroke(
            r.right_top() + vec2(-14.0, 22.0),
            30.0 + i as f32 * 24.0,
            Stroke::new(8.0, band),
        );
    }
    chip_drawing(p, Rect::from_min_size(r.min + vec2(20.0, 42.0), vec2(38.0, 30.0)));
    let pale = Color32::from_rgb(0xEC, 0xF2, 0xEF);
    p.text(r.min + vec2(20.0, 16.0), Align2::LEFT_TOP, "ID CARD", FontId::proportional(12.0), pale);
    let mut job =
        text::LayoutJob::simple(name.to_owned(), FontId::proportional(14.5), PAPER, r.width() - 40.0);
    job.wrap.max_rows = 2;
    let g = p.layout_job(job);
    p.galley(pos2(r.left() + 20.0, r.bottom() - 16.0 - g.size().y), g, PAPER);
}

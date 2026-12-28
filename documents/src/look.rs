//! What goes on a page: a name as handwriting, a picture, or text. Letters are
//! drawn as shapes, so they look the same everywhere and need no font.

use crate::Problem;
use image::{DynamicImage, ImageDecoder, ImageReader};
use rustybuzz::ttf_parser::{GlyphId, OutlineBuilder};
use rustybuzz::{Face, UnicodeBuffer};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

const PLAIN: &[u8] = include_bytes!("../fonts/PTSans-Regular.ttf");
const INK_SIZE: f32 = 40.0;
const TEXT_SIZE: f32 = 10.0;
const EDGE: f32 = 2.0;
/// Pictures are made at most this many pixels wide or tall.
const MOST_PIXELS: u32 = 1600;
/// How wide or tall a new picture is on the page, in points.
const PICTURE_SIZE: f32 = 160.0;

/// Kept in saved signatures by name, so a name must stay what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hand {
    Formal,
    Light,
    Upright,
    Bold,
    Quick,
    Wide,
    Elegant,
    Slanted,
    Thin,
    Pencil,
    Brush,
    Marker,
}

impl Hand {
    pub const ALL: [Hand; 12] = [
        Hand::Formal,
        Hand::Quick,
        Hand::Elegant,
        Hand::Wide,
        Hand::Light,
        Hand::Slanted,
        Hand::Thin,
        Hand::Pencil,
        Hand::Upright,
        Hand::Brush,
        Hand::Bold,
        Hand::Marker,
    ];

    fn font(self) -> &'static [u8] {
        match self {
            Hand::Formal => include_bytes!("../fonts/GreatVibes-Regular.ttf"),
            Hand::Light => include_bytes!("../fonts/Allura-Regular.ttf"),
            Hand::Upright => include_bytes!("../fonts/BadScript-Regular.ttf"),
            Hand::Bold => include_bytes!("../fonts/MarckScript-Regular.ttf"),
            Hand::Quick => include_bytes!("../fonts/Allison-Regular.ttf"),
            Hand::Wide => include_bytes!("../fonts/WindSong-Regular.ttf"),
            Hand::Elegant => include_bytes!("../fonts/MsMadi-Regular.ttf"),
            Hand::Slanted => include_bytes!("../fonts/Whisper-Regular.ttf"),
            Hand::Thin => include_bytes!("../fonts/Fuggles-Regular.ttf"),
            Hand::Pencil => include_bytes!("../fonts/SquarePeg-Regular.ttf"),
            Hand::Brush => include_bytes!("../fonts/Comforter-Regular.ttf"),
            Hand::Marker => include_bytes!("../fonts/VujahdayScript-Regular.ttf"),
        }
    }
}

type Curve = [(f32, f32); 4];

/// A single stroke of the pen. Kept in saved signatures by name, too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Line {
    Arc,
    Wave,
    Return,
    Loop,
    Swing,
    Double,
}

impl Line {
    pub const ALL: [Line; 6] = [Line::Arc, Line::Wave, Line::Return, Line::Loop, Line::Swing, Line::Double];

    /// The way the pen goes, each inner list without lifting it.
    fn ways(self) -> &'static [&'static [Curve]] {
        match self {
            Line::Arc => &[&[[(0.0, 0.0), (36.0, -7.0), (78.0, -4.0), (125.0, 6.0)]]],
            Line::Wave => &[&[
                [(0.0, 0.0), (18.0, 14.0), (38.0, 10.0), (55.0, 0.0)],
                [(55.0, 0.0), (72.0, -10.0), (92.0, -10.0), (125.0, 8.0)],
            ]],
            Line::Return => &[&[
                [(12.0, 0.0), (50.0, 3.0), (90.0, 7.0), (120.0, 12.0)],
                [(120.0, 12.0), (136.0, 15.0), (128.0, 4.0), (100.0, 0.0)],
                [(100.0, 0.0), (70.0, -5.0), (30.0, -8.0), (0.0, -7.0)],
            ]],
            Line::Loop => &[&[
                [(0.0, 0.0), (34.0, -6.0), (72.0, -6.0), (86.0, 8.0)],
                [(86.0, 8.0), (96.0, 20.0), (76.0, 28.0), (72.0, 14.0)],
                [(72.0, 14.0), (68.0, -2.0), (100.0, -6.0), (135.0, 6.0)],
            ]],
            Line::Swing => &[&[[(0.0, 0.0), (30.0, 6.0), (80.0, 20.0), (120.0, 42.0)]]],
            Line::Double => &[
                &[[(0.0, 0.0), (40.0, 1.0), (85.0, 4.0), (125.0, 9.0)]],
                &[[(16.0, -8.0), (50.0, -7.0), (80.0, -5.0), (108.0, -1.0)]],
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ink {
    Blue,
    Black,
}

impl Ink {
    fn rgb(self) -> &'static str {
        match self {
            Ink::Blue => "0.07 0.16 0.47",
            Ink::Black => "0.08 0.08 0.09",
        }
    }
}

/// Pixels of a picture; `alpha` says how much of each one shows.
#[derive(Clone)]
pub struct Pixels {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
    pub alpha: Vec<u8>,
}

/// Something to put on a page, `width` by `height` points.
#[derive(Clone)]
pub struct Look {
    pub width: f32,
    pub height: f32,
    /// PDF drawing commands, from the bottom left. A picture is called `/Im`.
    pub(crate) draw: Vec<u8>,
    pub(crate) picture: Option<Pixels>,
}

/// Turns letters into PDF drawing commands and notes how far they reach.
struct Pen {
    out: String,
    scale: f32,
    at: (f32, f32),
    last: (f32, f32),
    /// Sine and cosine of the angle everything is turned by.
    turn: (f32, f32),
    /// Left, bottom, right, top.
    reach: Option<[f32; 4]>,
}

impl Pen {
    fn new(angle: f32) -> Self {
        let turn = angle.to_radians().sin_cos();
        Pen { turn, out: String::new(), scale: 1.0, at: (0.0, 0.0), last: (0.0, 0.0), reach: None }
    }

    fn point(&mut self, x: f32, y: f32) {
        let (px, py) = (self.at.0 + x * self.scale, self.at.1 + y * self.scale);
        let (sin, cos) = self.turn;
        let p = (px * cos - py * sin, px * sin + py * cos);
        let r = self.reach.get_or_insert([p.0, p.1, p.0, p.1]);
        *r = [r[0].min(p.0), r[1].min(p.1), r[2].max(p.0), r[3].max(p.1)];
        let _ = write!(self.out, "{:.3} {:.3} ", p.0, p.1);
        self.last = (x, y);
    }

    /// One line of text from `at`; returns where the next would go on.
    fn write(&mut self, text: &str, fonts: &[Face], size: f32) -> f32 {
        let has = |f: &Face, c: char| f.glyph_index(c).is_some();
        let font_of = |c: char| fonts.iter().position(|f| has(f, c)).unwrap_or(0);
        let mut rest = text;
        while let Some(first) = rest.chars().next() {
            let n = font_of(first);
            // Spaces stay with the letters before them.
            let end = rest.find(|c: char| !c.is_whitespace() && font_of(c) != n).unwrap_or(rest.len());
            let (run, after) = rest.split_at(end);
            rest = after;
            let font = &fonts[n];
            self.scale = size / font.units_per_em() as f32;
            let mut letters = UnicodeBuffer::new();
            letters.push_str(run);
            let shaped = rustybuzz::shape(font, &[], letters);
            for (g, p) in shaped.glyph_infos().iter().zip(shaped.glyph_positions()) {
                let start = self.at;
                self.at = (start.0 + p.x_offset as f32 * self.scale, start.1 + p.y_offset as f32 * self.scale);
                if font.outline_glyph(GlyphId(g.glyph_id as u16), self).is_some() {
                    self.out.push_str("f\n");
                }
                self.at = (start.0 + p.x_advance as f32 * self.scale, start.1);
            }
        }
        self.at.0
    }

    /// Everything drawn, moved so that it fills its box from the bottom left.
    fn look(self, ink: Ink, from: Option<[f32; 4]>) -> Look {
        let Some(r) = from.or(self.reach) else {
            return Look { width: 60.0, height: 20.0, draw: vec![], picture: None };
        };
        let (dx, dy) = (EDGE - r[0], EDGE - r[1]);
        Look {
            width: r[2] - r[0] + 2.0 * EDGE,
            height: r[3] - r[1] + 2.0 * EDGE,
            draw: format!("{} rg 1 0 0 1 {dx:.3} {dy:.3} cm\n{}", ink.rgb(), self.out).into_bytes(),
            picture: None,
        }
    }
}

impl OutlineBuilder for Pen {
    fn move_to(&mut self, x: f32, y: f32) {
        self.point(x, y);
        self.out.push_str("m\n");
    }

    fn line_to(&mut self, x: f32, y: f32) {
        self.point(x, y);
        self.out.push_str("l\n");
    }

    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        // PDF only has curves with two handles.
        let (x0, y0) = self.last;
        let near = |a: f32, b: f32| a + (b - a) * 2.0 / 3.0;
        self.curve_to(near(x0, x1), near(y0, y1), near(x, x1), near(y, y1), x, y);
    }

    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.point(x1, y1);
        self.point(x2, y2);
        self.point(x, y);
        self.out.push_str("c\n");
    }

    fn close(&mut self) {
        self.out.push_str("h\n");
    }
}

fn faces(list: &[&'static [u8]]) -> Vec<Face<'static>> {
    list.iter().filter_map(|b| Face::from_slice(b, 0)).collect()
}

/// The size at which small letters are as tall in every font.
fn ink_size(font: &Face) -> f32 {
    let a = font.glyph_index('a').and_then(|g| font.glyph_bounding_box(g));
    let height = a.map_or(0.0, |b| b.height() as f32 / font.units_per_em() as f32);
    if height > 0.0 { (INK_SIZE * 0.32 / height).min(INK_SIZE * 2.5) } else { INK_SIZE }
}

/// A name written by hand, going up by `angle` degrees, with a stroke under it
/// if wanted.
pub fn signature(name: &str, hand: Hand, ink: Ink, stroke: bool, angle: f32) -> Look {
    let mut pen = Pen::new(angle);
    let fonts = faces(&[hand.font(), Hand::Formal.font(), PLAIN]);
    let size = fonts.first().map_or(INK_SIZE, ink_size);
    let end = pen.write(name.trim(), &fonts, size);
    if stroke && pen.reach.is_some() {
        // Thin at both ends, like one quick move of a pen.
        (pen.at, pen.scale) = ((0.0, 0.0), 1.0);
        let (left, w) = (end * 0.12, end * 0.92);
        pen.move_to(left, -9.0);
        pen.curve_to(left + w * 0.3, -14.5, left + w * 0.65, -11.0, left + w, -3.5);
        pen.curve_to(left + w * 0.66, -12.6, left + w * 0.3, -16.6, left, -9.0);
        pen.close();
        pen.out.push_str("f\n");
    }
    pen.look(ink, None)
}

/// A stroke of the pen, thin where it starts and ends.
pub fn line(line: Line, ink: Ink, angle: f32) -> Look {
    const STEPS: usize = 24;
    const HALF: f32 = 0.85;
    let mut pen = Pen::new(angle);
    for way in line.ways() {
        let last = (way.len() * STEPS) as f32;
        let (mut left, mut right) = (vec![], vec![]);
        for (n, [a, b, c, d]) in way.iter().enumerate() {
            for step in usize::from(n > 0)..=STEPS {
                let t = step as f32 / STEPS as f32;
                let u = 1.0 - t;
                let mix = |a: f32, b: f32, c: f32, d: f32| {
                    u * u * u * a + 3.0 * u * u * t * b + 3.0 * u * t * t * c + t * t * t * d
                };
                let go = |a: f32, b: f32, c: f32, d: f32| {
                    u * u * (b - a) + 2.0 * u * t * (c - b) + t * t * (d - c)
                };
                let (x, y) = (mix(a.0, b.0, c.0, d.0), mix(a.1, b.1, c.1, d.1));
                let (dx, dy) = (go(a.0, b.0, c.0, d.0), go(a.1, b.1, c.1, d.1));
                let whole = ((n * STEPS + step) as f32 / last * std::f32::consts::PI).sin();
                let half = 0.12 + HALF * whole.max(0.0).sqrt();
                let long = dx.hypot(dy).max(0.001);
                left.push((x - dy / long * half, y + dx / long * half));
                right.push((x + dy / long * half, y - dx / long * half));
            }
        }
        for (n, p) in left.iter().chain(right.iter().rev()).enumerate() {
            if n == 0 {
                pen.move_to(p.0, p.1);
            } else {
                pen.line_to(p.0, p.1);
            }
        }
        pen.close();
        pen.out.push_str("f\n");
    }
    pen.look(ink, None)
}

/// Several looks as one. Each comes with its place from the top left and how
/// much bigger it is made.
pub fn joined(parts: &[(Look, f32, f32, f32)]) -> Look {
    let shown = || parts.iter().filter(|p| !p.0.is_blank());
    let left = shown().map(|p| p.1).fold(f32::MAX, f32::min);
    let top = shown().map(|p| p.2).fold(f32::MAX, f32::min);
    let right = shown().map(|(l, x, _, s)| x + l.width * s).fold(f32::MIN, f32::max);
    let bottom = shown().map(|(l, _, y, s)| y + l.height * s).fold(f32::MIN, f32::max);
    if shown().next().is_none() {
        return Pen::new(0.0).look(Ink::Blue, None);
    }
    let mut draw = vec![];
    for (l, x, y, s) in shown() {
        let (x, y) = (x - left, bottom - y - l.height * s);
        draw.extend(format!("q {s:.4} 0 0 {s:.4} {x:.3} {y:.3} cm\n").into_bytes());
        draw.extend(&l.draw);
        draw.extend(b"Q\n");
    }
    Look { width: right - left, height: bottom - top, draw, picture: None }
}

/// Plain text, one line under another.
pub fn text(text: &str, ink: Ink) -> Look {
    let fonts = faces(&[PLAIN]);
    let step = TEXT_SIZE * 1.3;
    let text = text.trim_end();
    let mut pen = Pen::new(0.0);
    let (mut right, mut bottom) = (0f32, 0.0);
    for (n, line) in text.lines().enumerate() {
        bottom = -(n as f32) * step;
        pen.at = (0.0, bottom);
        right = right.max(pen.write(&line.replace('\t', "    "), &fonts, TEXT_SIZE));
    }
    // The same height whatever letters are in it, so lines don't jump while typing.
    let room = pen.reach.map(|_| [0.0, bottom - TEXT_SIZE * 0.28, right, TEXT_SIZE * 0.78]);
    pen.look(ink, room)
}

/// Reads a PNG or JPEG file, turned the way its camera held it.
pub fn open_picture(bytes: &[u8]) -> Result<DynamicImage, Problem> {
    let read = || -> image::ImageResult<DynamicImage> {
        let mut from = ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format()?.into_decoder()?;
        let turned = from.orientation()?;
        let mut all = DynamicImage::from_decoder(from)?;
        all.apply_orientation(turned);
        Ok(all)
    };
    let all = read().map_err(|_| Problem::NotPicture)?;
    if all.width() == 0 || all.height() == 0 {
        return Err(Problem::NotPicture);
    }
    let big = all.width().max(all.height()) > MOST_PIXELS;
    Ok(if big { all.resize(MOST_PIXELS, MOST_PIXELS, image::imageops::FilterType::Triangle) } else { all })
}

/// A picture. Without its paper, only what is darker than the paper shows.
pub fn picture(from: &DynamicImage, without_paper: bool) -> Look {
    let all = from.to_rgba8();
    let (width, height) = all.dimensions();
    let mut p = Pixels { width, height, rgb: vec![], alpha: vec![] };
    let light = |c: &[u8; 4]| (c[0] as u32 * 299 + c[1] as u32 * 587 + c[2] as u32 * 114) / 1000;
    // Paper in a photo is never quite white: most of the picture is paper.
    let paper = without_paper.then(|| {
        let mut all_light: Vec<u32> = all.pixels().map(|c| light(&c.0)).collect();
        let middle = all_light.len() / 2;
        (*all_light.select_nth_unstable(middle).1).max(60)
    });
    for c in all.pixels() {
        p.rgb.extend(&c.0[..3]);
        p.alpha.push(match paper {
            Some(paper) => {
                // Clear at 85% of the paper's light, solid at 55%.
                let share = (paper * 85 / 100).saturating_sub(light(&c.0)) * 255 / (paper * 30 / 100);
                (share.min(255) * c.0[3] as u32 / 255) as u8
            }
            None => c.0[3],
        });
    }
    let scale = PICTURE_SIZE / width.max(height) as f32;
    let (w, h) = (width as f32 * scale, height as f32 * scale);
    Look { width: w, height: h, draw: format!("{w:.3} 0 0 {h:.3} 0 0 cm /Im Do\n").into_bytes(), picture: Some(p) }
}

impl Look {
    pub fn is_blank(&self) -> bool {
        self.draw.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_have_shapes() {
        for hand in Hand::ALL {
            let short = signature("Ana", hand, Ink::Blue, false, 0.0);
            let long = signature("Đorđe Živković-Šćepan", hand, Ink::Blue, true, 0.0);
            assert!(!short.is_blank() && long.width > short.width * 2.0, "{hand:?}");
            assert!(!signature("Ђорђе Живковић", hand, Ink::Black, true, 5.0).is_blank());
        }
        assert!(signature("  ", Hand::Light, Ink::Blue, true, 0.0).is_blank());
        assert!(text("\n", Ink::Black).is_blank());
    }

    #[test]
    fn lines_keep_their_height() {
        let (one, two) = (text("a", Ink::Black), text("aĐ\nqž", Ink::Black));
        assert_eq!(one.height, text("ĐŽgj", Ink::Black).height);
        assert!((two.height - one.height - TEXT_SIZE * 1.3).abs() < 0.01);
    }

    #[test]
    fn paper_goes_away() {
        // Greyish paper with one dark line.
        let photo = image::RgbImage::from_fn(40, 20, |_, y| if y == 10 { [20, 20, 60].into() } else { [205, 200, 190].into() });
        let photo = DynamicImage::ImageRgb8(photo);
        let p = picture(&photo, true).picture.unwrap();
        assert_eq!((p.alpha[0], p.alpha[10 * 40]), (0, 255));
        assert!(picture(&photo, false).picture.unwrap().alpha.iter().all(|a| *a == 255));
        assert!(matches!(open_picture(b"text"), Err(Problem::NotPicture)));
    }
}

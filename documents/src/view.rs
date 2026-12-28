//! Pictures of pages and of what goes on them, for the window.

use crate::{pdf, Look, Problem};
use hayro::hayro_interpret::{util::TransformExt, InterpreterSettings};
use hayro::hayro_syntax::Pdf;
use hayro::vello_cpu::{color::palette::css, peniko::ImageAlphaType};
use hayro::{render, PixmapSettings, RenderCache, RenderSettings};
use std::sync::Arc;

/// A PDF that can be signed.
#[derive(Clone)]
pub struct Document {
    pub bytes: Arc<Vec<u8>>,
    pub pages: Vec<Page>,
}

/// A page as one sees it, turned upright, in points.
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub width: f32,
    pub height: f32,
    /// From a place seen on the page (from the top left) to one in the file.
    pub(crate) to_file: [f64; 6],
}

/// RGBA pixels.
pub struct Picture {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
}

impl Document {
    pub fn open(bytes: Vec<u8>) -> Result<Self, Problem> {
        let count = pdf::check(&bytes)?;
        let bytes = Arc::new(bytes);
        let file = Pdf::new(bytes.clone()).map_err(|_| Problem::NotPdf)?;
        let pages: Vec<_> = file
            .pages()
            .iter()
            .map(|p| {
                let (width, height) = p.render_dimensions();
                Page { width, height, to_file: p.initial_transform(true).to_kurbo().inverse().as_coeffs() }
            })
            .collect();
        // Two readers have to agree on which page is which.
        if pages.is_empty() || pages.len() != count {
            return Err(Problem::NotPdf);
        }
        Ok(Document { bytes, pages })
    }

    /// Draws a page about this many pixels wide.
    pub fn draw(&self, page: usize, width: f32) -> Result<Picture, Problem> {
        draw(Pdf::new(self.bytes.clone()).map_err(|_| Problem::NotPdf)?, page, width, true)
    }
}

impl Look {
    /// Draws this alone, about this many pixels wide, with nothing behind it.
    pub fn picture(&self, width: f32) -> Result<Picture, Problem> {
        draw(Pdf::new(pdf::alone(self)?).map_err(|_| Problem::NotPdf)?, 0, width, false)
    }
}

fn draw(file: Pdf, page: usize, width: f32, paper: bool) -> Result<Picture, Problem> {
    let pages = file.pages();
    let page = pages.get(page).ok_or(Problem::NotPdf)?;
    let (w, h) = page.render_dimensions();
    // Very long pages get fewer pixels rather than too many.
    let scale = (width / w).min(4000.0 / h);
    let size = PixmapSettings {
        x_scale: scale,
        y_scale: scale,
        bg_color: if paper { css::WHITE } else { css::TRANSPARENT },
    };
    let made = render(page, &RenderCache::new(), &InterpreterSettings::default(), &RenderSettings::default(), &size);
    let (width, height) = (made.width() as usize, made.height() as usize);
    Ok(Picture { width, height, rgba: made.take_rgba8(ImageAlphaType::Alpha) })
}

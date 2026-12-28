//! Signatures people put together themselves, from letters and strokes. They
//! are kept in the program's own folder, which only this user can read.

use crate::look::{self, Hand, Ink, Line, Look};
use bridge_core::{store, Error};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum What {
    Letters { text: String, hand: Hand },
    Line(Line),
}

/// One part and where it is, in points from the top left.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Part {
    pub what: What,
    /// Degrees it goes up by.
    pub angle: f32,
    pub x: f32,
    pub y: f32,
    pub scale: f32,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Mine {
    pub parts: Vec<Part>,
}

impl Mine {
    pub fn look(&self, ink: Ink) -> Look {
        let part = |p: &Part| match &p.what {
            What::Letters { text, hand } => look::signature(text, *hand, ink, false, p.angle),
            What::Line(l) => look::line(*l, ink, p.angle),
        };
        look::joined(&self.parts.iter().map(|p| (part(p), p.x, p.y, p.scale)).collect::<Vec<_>>())
    }

    /// The letters in it, for programs that read documents aloud.
    pub fn words(&self) -> String {
        let letters = self.parts.iter().filter_map(|p| match &p.what {
            What::Letters { text, .. } => Some(text.trim()),
            What::Line(_) => None,
        });
        letters.collect::<Vec<_>>().join(" ")
    }
}

fn place() -> PathBuf {
    store::folder().join("signatures.json")
}

pub fn load() -> Vec<Mine> {
    let Ok(text) = std::fs::read(place()) else { return vec![] };
    serde_json::from_slice(&text).unwrap_or_else(|_| {
        // Keep the unreadable file instead of writing over it.
        let _ = std::fs::rename(place(), place().with_extension("damaged.json"));
        vec![]
    })
}

pub fn save(all: &[Mine]) -> Result<(), Error> {
    let text = serde_json::to_vec_pretty(all).map_err(|e| Error::Save(e.to_string()))?;
    store::write_private(&place(), &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_make_one() {
        let part = |what, x, y| Part { what, angle: 6.0, x, y, scale: 0.5 };
        let ana = What::Letters { text: "Ana".into(), hand: Hand::Quick };
        let mine = Mine {
            parts: vec![
                part(ana, 40.0, 30.0),
                part(What::Letters { text: " ".into(), hand: Hand::Wide }, 0.0, 0.0),
                part(What::Line(Line::Loop), 60.0, 70.0),
            ],
        };
        let line = look::line(Line::Loop, Ink::Blue, 6.0);
        let all = mine.look(Ink::Blue);
        // From the letters' top left to the stroke's bottom right; blanks don't count.
        assert!((all.width - (20.0 + line.width / 2.0)).abs() < 0.01, "{}", all.width);
        assert!((all.height - (40.0 + line.height / 2.0)).abs() < 0.01, "{}", all.height);
        assert_eq!(mine.words().trim(), "Ana");
        let kept = serde_json::to_string(&mine).unwrap();
        assert_eq!(serde_json::from_str::<Mine>(&kept).unwrap(), mine);
        assert!(Mine::default().look(Ink::Black).is_blank());
    }

    #[test]
    fn strokes_go_up_when_turned() {
        for l in Line::ALL {
            let (flat, up) = (look::line(l, Ink::Blue, 0.0), look::line(l, Ink::Blue, 20.0));
            assert!(!flat.is_blank() && up.height > flat.height, "{l:?}");
        }
    }
}

//! The system's clipboard. It is opened on first use and kept open: on Linux,
//! what was copied goes away with the program that copied it.

use arboard::{Clipboard, Error};
use limitless_ui::prelude::clipboard;
use std::cell::RefCell;

thread_local! {
    static OPEN: RefCell<Option<Clipboard>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&mut Clipboard) -> Result<R, Error>) -> Result<R, Error> {
    OPEN.with(|c| {
        let mut c = c.borrow_mut();
        if c.is_none() {
            *c = Some(Clipboard::new()?);
        }
        f(c.as_mut().expect("just opened"))
    })
}

pub fn copy(text: &str) -> Result<(), Error> {
    with(|c| c.set_text(text))
}

/// Has text boxes and selectable text use it too.
pub fn connect() {
    clipboard::set_provider(
        || with(|c| c.get_text()).ok(),
        |text| {
            if let Err(e) = copy(text) {
                eprintln!("couldn't copy: {e}");
            }
        },
    );
}

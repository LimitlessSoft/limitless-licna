#![cfg_attr(windows, windows_subsystem = "windows")]

mod api;
mod browsers;
mod clip;
mod service;
mod state;
mod theme;
mod ui;
mod words;

use bridge_core::store::Settings;
use limitless_ui::prelude::{run, set_app_id, Backend, Text};
use state::Shared;
use std::path::PathBuf;

struct Args {
    screenshot: Option<PathBuf>,
    /// With a screenshot: which page or dialog to show.
    show: String,
    /// A document to sign, opened right away.
    document: Option<PathBuf>,
}

fn args() -> Args {
    let mut a = Args { screenshot: None, show: String::new(), document: None };
    let mut it = std::env::args_os().skip(1);
    while let Some(x) = it.next() {
        match x.to_str() {
            Some("--screenshot") => match it.next() {
                Some(p) => a.screenshot = Some(p.into()),
                None => {
                    eprintln!("--screenshot needs a file name");
                    std::process::exit(2);
                }
            },
            Some("--show") => a.show = it.next().and_then(|s| s.into_string().ok()).unwrap_or_default(),
            _ => a.document = Some(x.into()),
        }
    }
    a
}

/// The toolkit knows where the usual fonts are. Where there is none of those,
/// the system is asked for its own.
fn find_font() {
    if Text::load_default().is_ok() {
        return;
    }
    let ask = std::process::Command::new("fc-match").args(["-f", "%{file}", "sans:fontformat=TrueType"]).output();
    if let Ok(out) = ask {
        std::env::set_var("LIMITLESS_UI_FONT", String::from_utf8_lossy(&out.stdout).trim());
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = args();
    find_font();
    if let Some(path) = args.screenshot {
        // Pictures use a throwaway practice card and never touch the person's settings.
        let dir = std::env::temp_dir().join(format!("card-bridge-shot-{}", std::process::id()));
        std::env::set_var("CARD_BRIDGE_HOME", dir);
        // Only pages that need a card get the practice card.
        std::env::set_var(bridge_core::readers::PRACTICE_ONLY, if args.show.is_empty() { "none" } else { "1" });
        let shared = Shared::new(Settings::load());
        if shared.lock().settings.api_enabled {
            api::start(&shared);
        }
        let saved = ui::picture(&shared, &args.show, args.document.as_deref(), &path);
        let _ = std::fs::remove_dir_all(bridge_core::store::folder());
        return saved;
    }

    let shared = Shared::new(Settings::load());
    ui::tidy_up();
    if shared.lock().settings.api_enabled {
        api::start(&shared);
    }
    set_app_id("card-bridge");
    clip::connect();
    let app = ui::App::new(shared.clone());
    if let Some(d) = args.document {
        app.sign_file(d);
    }
    shared.watch_readers();
    run(app.window(), &[Backend::Cpu])
}

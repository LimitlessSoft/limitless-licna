#![cfg_attr(windows, windows_subsystem = "windows")]

mod api;
mod browsers;
mod service;
mod state;
mod theme;
mod ui;

use bridge_core::store::Settings;
use eframe::egui;
use state::Shared;
use std::path::PathBuf;

struct Args {
    screenshot: Option<PathBuf>,
    /// With a screenshot: which page or dialog to show.
    show: String,
}

fn args() -> Args {
    let mut a = Args { screenshot: None, show: String::new() };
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
            _ => {}
        }
    }
    a
}

fn main() -> eframe::Result {
    let args = args();
    let shot = args.screenshot.is_some();
    if shot {
        // Pictures use a throwaway practice card and never touch the person's settings.
        let dir = std::env::temp_dir().join(format!("card-bridge-shot-{}", std::process::id()));
        std::env::set_var("CARD_BRIDGE_HOME", dir);
        // Only pages that need a card get the practice card.
        std::env::set_var(bridge_core::readers::PRACTICE_ONLY, if args.show.is_empty() { "none" } else { "1" });
    }

    let shared = Shared::new(Settings::load());
    if shot {
        ui::prepare_picture(&shared, &args.show);
    } else {
        ui::tidy_up();
    }
    if shared.lock().settings.api_enabled {
        api::start(&shared);
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Lična")
        .with_app_id("card-bridge")
        .with_inner_size([1080.0, 740.0])
        .with_min_inner_size([820.0, 560.0]);
    if shot {
        viewport = viewport.with_active(false);
        if cfg!(windows) {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    }
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions { viewport, ..Default::default() };
    #[cfg(target_os = "macos")]
    if shot {
        options.event_loop_builder = Some(Box::new(|b| {
            use winit::platform::macos::EventLoopBuilderExtMacOS;
            b.with_activate_ignoring_other_apps(false);
        }));
    }

    let result = eframe::run_native(
        "Lična",
        options,
        Box::new(move |cc| {
            theme::apply(&cc.egui_ctx);
            shared.attach(cc.egui_ctx.clone());
            shared.watch_readers();
            Ok(Box::new(ui::App::new(shared, args.screenshot, &args.show)))
        }),
    );
    if shot {
        let _ = std::fs::remove_dir_all(bridge_core::store::folder());
    }
    result
}

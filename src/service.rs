//! Gets this computer ready for card readers: turns the card service on and
//! installs the USB reader driver. The system asks for the password itself.

use crate::state::Shared;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

const ASK: &str = "/usr/bin/pkexec";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const PACMAN: &str = "/usr/bin/pacman";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Fix {
    TurnOn,
    AddDriver,
}

/// What this computer has, as far as card readers go.
#[derive(Clone, Copy, PartialEq)]
pub struct Computer {
    pub can_turn_on: bool,
    pub driver_missing: bool,
    pub can_add_driver: bool,
}

impl Computer {
    pub fn look() -> Self {
        let has = |p: &str| Path::new(p).exists();
        let linux = cfg!(target_os = "linux");
        let drivers = std::fs::read_dir("/usr/lib/pcsc/drivers").is_ok_and(|mut d| d.next().is_some());
        Computer {
            can_turn_on: linux && has(ASK) && has(SYSTEMCTL) && has("/usr/lib/systemd/system/pcscd.socket"),
            driver_missing: linux && !drivers,
            can_add_driver: linux && has(ASK) && has(PACMAN),
        }
    }
}

impl Fix {
    pub fn button(self) -> &'static str {
        match self {
            Fix::TurnOn => "Uključi čitače kartica",
            Fix::AddDriver => "Instaliraj podršku za čitač",
        }
    }

    fn command(self) -> Command {
        let mut c = Command::new(ASK);
        match self {
            Fix::TurnOn => c.args([SYSTEMCTL, "enable", "--now", "pcscd.socket"]),
            // The service only looks for new drivers when it starts.
            Fix::AddDriver => c.args([
                "/bin/sh",
                "-c",
                "/usr/bin/pacman -S --needed --noconfirm ccid && /usr/bin/systemctl try-restart pcscd.service",
            ]),
        };
        c
    }

    /// Runs in the background; the page shows a spinner until it's done.
    pub fn start(self, shared: &Arc<Shared>) {
        if std::mem::replace(&mut shared.lock().fixing, true) {
            return;
        }
        let me = shared.clone();
        std::thread::spawn(move || {
            let r = run(self.command());
            me.lock().fixing = false;
            match (r, self) {
                (Ok(()), Fix::TurnOn) => me.toast("Čitači kartica su uključeni", true),
                (Ok(()), Fix::AddDriver) => me.toast("Podrška za čitač je instalirana", true),
                (Err(e), _) => me.toast(e, false),
            }
            me.look_again();
        });
    }
}

fn run(mut c: Command) -> Result<(), String> {
    let out = c.stdin(Stdio::null()).output().map_err(|e| format!("Nije uspelo: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(()),
        Some(126) => Err("Ništa nije promenjeno, jer lozinka nije uneta".into()),
        _ => {
            let said = String::from_utf8_lossy(&out.stderr);
            let last = said.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("razlog nije naveden");
            Err(format!("Nije uspelo: {}", last.trim()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn says_how_it_went() {
        let sh = |s: &str| {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", s]);
            run(c)
        };
        assert_eq!(sh("exit 0"), Ok(()));
        assert!(sh("exit 126").unwrap_err().contains("Ništa nije promenjeno"));
        assert_eq!(sh("echo first >&2; echo 'no network' >&2; exit 1").unwrap_err(), "Nije uspelo: no network");
    }
}

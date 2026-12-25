//! Settings and history, kept in a folder only this user can read.

use crate::crypto::{random, Hash};
use crate::error::{Error, Result};
use crate::practice::PracticeState;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub api_enabled: bool,
    /// Whether programs may delete keys, certificates and files from cards. Off
    /// until switched on, like the original's own setting.
    pub allow_deleting: bool,
    pub apps: Vec<AppKey>,
    pub activity: Vec<Activity>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { api_enabled: true, allow_deleting: false, apps: vec![], activity: vec![] }
    }
}

/// An app that may use the local API. Only a hash of its key is kept.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct AppKey {
    pub name: String,
    pub key_hash: String,
    /// The website allowed to call with this key, for apps that run in a browser.
    pub origin: Option<String>,
    pub created: i64,
    pub last_used: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Activity {
    pub time: i64,
    pub who: String,
    pub what: String,
    pub ok: bool,
}

pub fn folder() -> PathBuf {
    if let Some(p) = std::env::var_os("CARD_BRIDGE_HOME") {
        return p.into();
    }
    let home = || PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    if cfg!(windows) {
        PathBuf::from(std::env::var_os("APPDATA").unwrap_or_default()).join("CardBridge")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/CardBridge")
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home().join(".local/share"))
            .join("card-bridge")
    }
}

/// Writes to a side file and swaps it in, so a crash never leaves half a file.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let run = || -> std::io::Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        let mut open = std::fs::OpenOptions::new();
        open.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            open.mode(0o600);
        }
        std::io::Write::write_all(&mut open.open(&tmp)?, data)?;
        std::fs::rename(&tmp, path)
    };
    run().map_err(|e| Error::Other(format!("Couldn't save: {e}")))
}

impl Settings {
    pub fn load() -> Self {
        let path = folder().join("settings.json");
        let Ok(text) = std::fs::read(&path) else { return Self::default() };
        serde_json::from_slice(&text).unwrap_or_else(|_| {
            // Keep the unreadable file for a closer look instead of replacing it.
            let _ = std::fs::rename(&path, path.with_extension("damaged.json"));
            Self::default()
        })
    }

    pub fn save(&self) -> Result<()> {
        let text = serde_json::to_vec_pretty(self).map_err(|e| Error::Other(e.to_string()))?;
        write_private(&folder().join("settings.json"), &text)
    }

    pub fn log(&mut self, who: &str, what: impl Into<String>, ok: bool) {
        self.activity.insert(
            0,
            Activity { time: chrono::Utc::now().timestamp(), who: who.into(), what: what.into(), ok },
        );
        self.activity.truncate(200);
    }

    /// Adds an app and returns its key, which can't be shown again later.
    pub fn add_app(&mut self, name: &str, origin: Option<String>) -> Result<String> {
        let key = format!("cb_{}", crate::cert::hex(&random(24)?, "").to_lowercase());
        self.apps.push(AppKey {
            name: name.into(),
            key_hash: hash_key(&key),
            origin,
            created: chrono::Utc::now().timestamp(),
            last_used: None,
        });
        Ok(key)
    }

    pub fn find_app(&mut self, key: &str) -> Option<&mut AppKey> {
        let h = hash_key(key);
        self.apps.iter_mut().find(|a| a.key_hash == h)
    }
}

fn hash_key(key: &str) -> String {
    crate::cert::hex(&Hash::Sha256.digest(key.as_bytes()), "")
}

pub fn load_practice() -> Result<PracticeState> {
    let path = folder().join("practice-card.json");
    if let Ok(b) = std::fs::read(&path) {
        if let Ok(s) = serde_json::from_slice::<PracticeState>(&b) {
            if !s.is_old() {
                return Ok(s);
            }
            let s = s.upgraded()?;
            save_practice(&s)?;
            return Ok(s);
        }
    }
    let s = PracticeState::create()?;
    save_practice(&s)?;
    Ok(s)
}

pub fn save_practice(s: &PracticeState) -> Result<()> {
    let text = serde_json::to_vec_pretty(s).map_err(|e| Error::Other(e.to_string()))?;
    write_private(&folder().join("practice-card.json"), &text)
}

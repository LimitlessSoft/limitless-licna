//! Adds the security module to browsers, with the tool that comes with the
//! security library they all use on Linux. Firefox and its relatives keep a list
//! of modules in each profile; Chrome and its relatives share one list. They read
//! it when they start, so they have to be closed.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Plain letters: this name goes through other programs' tools.
pub const NAME: &str = "Licna";
/// The program's first name; browsers may still list the module under it.
const OLD_NAME: &str = "Card Bridge";
const TOOL: &str = "/usr/bin/modutil";
const CHROME: &str = "Chrome i slični pregledači";

/// Firefox and browsers made from it, with their folders under the settings
/// folder and, for older versions, under the home folder.
const FIREFOX_KIND: [(&str, &str, &str); 5] = [
    ("Firefox", "mozilla/firefox", ".mozilla/firefox"),
    ("LibreWolf", "librewolf/librewolf", ".librewolf"),
    ("Zen", "zen", ".zen"),
    ("Waterfox", "waterfox", ".waterfox"),
    ("Floorp", "floorp", ".floorp"),
];

/// Folders of browsers made from Chromium, under the settings folder.
const CHROME_KIND: [&str; 8] = [
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "chromium",
    "microsoft-edge",
    "BraveSoftware/Brave-Browser",
    "vivaldi",
    "vivaldi-snapshot",
];

/// A browser, or several that share one list of modules.
#[derive(Debug, Clone, PartialEq)]
pub struct Browser {
    pub name: &'static str,
    /// Folders with a list of modules.
    lists: Vec<PathBuf>,
    /// Links that name the running process.
    locks: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum State {
    Open,
    NotSet,
    Set,
}

/// The browsers this can set up here: none without the tool for it.
pub fn all() -> Vec<Browser> {
    if !cfg!(target_os = "linux") || !Path::new(TOOL).exists() {
        return vec![];
    }
    let folder = |k: &str| std::env::var_os(k).map(PathBuf::from).filter(|p| p.is_absolute());
    let Some(home) = folder("HOME") else { return vec![] };
    let config = folder("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
    let data = folder("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
    all_in(&home, &config, &data)
}

fn all_in(home: &Path, config: &Path, data: &Path) -> Vec<Browser> {
    let mut found: Vec<_> = FIREFOX_KIND
        .iter()
        .map(|(name, new, old)| {
            let lists: Vec<_> = [config.join(new), home.join(old)].iter().flat_map(|r| profiles_in(r)).collect();
            Browser { name, locks: lists.iter().map(|p| p.join("lock")).collect(), lists }
        })
        .filter(|b| !b.lists.is_empty())
        .collect();
    // Chrome looks in the newer place only when the usual one isn't there.
    let (usual, newer) = (home.join(".pki/nssdb"), data.join("pki/nssdb"));
    found.push(Browser {
        name: CHROME,
        lists: vec![if !usual.exists() && newer.exists() { newer } else { usual }],
        locks: CHROME_KIND.iter().map(|c| config.join(c).join("SingletonLock")).collect(),
    });
    found
}

/// Every profile that has been used.
fn profiles_in(root: &Path) -> Vec<PathBuf> {
    let list = std::fs::read_to_string(root.join("profiles.ini")).unwrap_or_default();
    // An absolute path replaces the root when joined.
    list.lines()
        .filter_map(|l| l.strip_prefix("Path="))
        .map(|p| root.join(p.trim()))
        .filter(|p| p.join("cert9.db").exists())
        .collect()
}

fn modules(list: &Path) -> String {
    std::fs::read_to_string(list.join("pkcs11.txt")).unwrap_or_default()
}

fn has(list: &Path, module: &Path) -> bool {
    modules(list).contains(&*module.to_string_lossy())
}

/// Browsers leave a link whose target ends in their process number:
/// "address:+123" for the Firefox kind, "computer-123" for the Chrome kind.
fn runs(lock: &Path) -> bool {
    std::fs::read_link(lock)
        .ok()
        .and_then(|l| l.to_string_lossy().rsplit(['+', '-']).next().and_then(|n| n.parse::<u32>().ok()))
        .is_some_and(|n| Path::new(&format!("/proc/{n}")).exists())
}

impl Browser {
    /// Several browsers with one list.
    pub fn shared(&self) -> bool {
        self.name == CHROME
    }

    /// The name for buttons and messages.
    pub fn short(&self) -> &'static str {
        if self.shared() { "Chrome" } else { self.name }
    }

    pub fn look(&self, module: &Path) -> State {
        if module.exists() && self.lists.iter().all(|p| has(p, module)) {
            State::Set
        } else if self.is_open() {
            State::Open
        } else {
            State::NotSet
        }
    }

    fn is_open(&self) -> bool {
        self.locks.iter().any(|l| runs(l))
    }

    fn closed(&self) -> Result<(), String> {
        if self.is_open() { Err(format!("Prvo zatvorite {}, pa pokušajte ponovo", if self.shared() { "Chrome, Edge, Brave i slične pregledače" } else { self.name })) } else { Ok(()) }
    }

    pub fn set_up(&self, module: &Path) -> Result<(), String> {
        self.closed()?;
        for p in self.lists.iter().filter(|p| !has(p, module)) {
            if !p.join("cert9.db").exists() {
                // No browser that shares this list has run yet.
                make_private(p).map_err(|e| format!("Folder pregledača nije napravljen: {e}"))?;
                tool(p, &["-create".as_ref()])?;
            }
            // An entry of ours that points to an old place.
            drop_entries(p)?;
            tool(p, &["-add".as_ref(), NAME.as_ref(), "-libfile".as_ref(), module.as_os_str()])?;
            if !has(p, module) {
                return Err(format!("{} nije sačuvao promenu", self.short()));
            }
        }
        Ok(())
    }

    pub fn remove(&self, module: &Path) -> Result<(), String> {
        self.closed()?;
        for p in self.lists.iter().filter(|p| has(p, module)) {
            drop_entries(p)?;
            if has(p, module) {
                return Err(format!("{} vodi modul pod drugim imenom. Uklonite ga tamo", self.short()));
            }
        }
        Ok(())
    }
}

fn make_private(folder: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(folder)
}

fn drop_entries(list: &Path) -> Result<(), String> {
    for name in [NAME, OLD_NAME] {
        let now = modules(list);
        if now.lines().any(|l| l.strip_prefix("name=").is_some_and(|n| n.trim_matches('"') == name)) {
            tool(list, &["-delete".as_ref(), name.as_ref()])?;
        }
    }
    Ok(())
}

fn tool(list: &Path, args: &[&std::ffi::OsStr]) -> Result<(), String> {
    let mut place = std::ffi::OsString::from("sql:");
    place.push(list);
    let out = Command::new(TOOL)
        .arg("-force")
        .arg("-dbdir")
        .arg(place)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Pregledač nije podešen: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let last = said.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("razlog nije naveden");
    Err(format!("Pregledač nije podešen: {}", last.trim()))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A made-up home folder, never the person's own.
    fn home(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("card-bridge-{name}-test-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        // Any PKCS#11 library will do; this one is part of the same package.
        std::fs::copy("/usr/lib/libnssckbi.so", root.join("module.so")).unwrap();
        root
    }

    fn found(home: &Path) -> Vec<Browser> {
        all_in(home, &home.join(".config"), &home.join(".local/share"))
    }

    #[test]
    fn firefox_and_its_relatives() {
        let root = home("firefox");
        for folder in [".config/mozilla/firefox", ".librewolf"] {
            let used = root.join(folder).join("abc.default-release");
            std::fs::create_dir_all(&used).unwrap();
            std::fs::create_dir_all(root.join(folder).join("never-used")).unwrap();
            let ini = "[Profile0]\nPath=abc.default-release\n[Profile1]\nPath=never-used\n";
            std::fs::write(root.join(folder).join("profiles.ini"), ini).unwrap();
            tool(&used, &["-create".as_ref()]).unwrap();
        }
        let list = found(&root);
        assert_eq!(list.iter().map(|b| b.name).collect::<Vec<_>>(), ["Firefox", "LibreWolf", "Chrome i slični pregledači"]);
        let (firefox, module) = (&list[0], root.join("module.so"));
        let used = firefox.lists[0].clone();
        assert_eq!(firefox.lists.len(), 1);

        assert_eq!(firefox.look(&module), State::NotSet);
        let lock = used.join("lock");
        symlink(format!("127.0.1.1:+{}", std::process::id()), &lock).unwrap();
        assert_eq!(firefox.look(&module), State::Open);
        assert!(firefox.set_up(&module).unwrap_err().contains("zatvorite Firefox"));
        std::fs::remove_file(&lock).unwrap();
        symlink("127.0.1.1:+4294967295", &lock).unwrap();
        assert_eq!(firefox.look(&module), State::NotSet);

        firefox.set_up(&module).unwrap();
        assert_eq!(firefox.look(&module), State::Set);
        assert_eq!(list[1].look(&module), State::NotSet);
        // Moved: the old entry makes way for the new one.
        let moved = root.join("moved.so");
        std::fs::copy(&module, &moved).unwrap();
        firefox.set_up(&moved).unwrap();
        assert!(has(&used, &moved) && !has(&used, &module));
        firefox.remove(&moved).unwrap();
        assert_eq!(firefox.look(&moved), State::NotSet);
        // Set up before the program got its new name: still counts, still removable.
        tool(&used, &["-add".as_ref(), OLD_NAME.as_ref(), "-libfile".as_ref(), moved.as_os_str()]).unwrap();
        assert_eq!(firefox.look(&moved), State::Set);
        firefox.remove(&moved).unwrap();
        assert_eq!(firefox.look(&moved), State::NotSet);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn chrome_and_its_relatives() {
        let root = home("chrome");
        let module = root.join("module.so");
        // Also before any of them ran: the list is made then.
        let chrome = &found(&root)[0];
        assert_eq!(chrome.lists, [root.join(".pki/nssdb")]);
        let settings = root.join(".config/BraveSoftware/Brave-Browser");
        std::fs::create_dir_all(&settings).unwrap();
        let lock = settings.join("SingletonLock");
        symlink(format!("my-computer-{}", std::process::id()), &lock).unwrap();
        assert_eq!(chrome.look(&module), State::Open);
        assert!(chrome.set_up(&module).unwrap_err().contains("zatvorite Chrome"));
        std::fs::remove_file(&lock).unwrap();
        chrome.set_up(&module).unwrap();
        assert_eq!(chrome.look(&module), State::Set);
        chrome.remove(&module).unwrap();
        assert_eq!(chrome.look(&module), State::NotSet);

        // The newer place counts only when the usual one isn't there.
        let newer = root.join(".local/share/pki/nssdb");
        std::fs::create_dir_all(&newer).unwrap();
        assert_eq!(found(&root)[0].lists, [root.join(".pki/nssdb")]);
        std::fs::remove_dir_all(root.join(".pki")).unwrap();
        assert_eq!(found(&root)[0].lists, [newer]);
        std::fs::remove_dir_all(root).unwrap();
    }
}

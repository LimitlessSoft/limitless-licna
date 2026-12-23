//! Adds the security module to Firefox, with the tool that comes with Firefox's
//! own security library. Firefox has to be closed: it reads the list at start.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Plain letters: this name goes through other programs' tools.
pub const NAME: &str = "Licna";
/// The program's first name; Firefox may still list the module under it.
const OLD_NAME: &str = "Card Bridge";
const TOOL: &str = "/usr/bin/modutil";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Firefox {
    /// No Firefox profile here, or no tool to change it with.
    NotFound,
    Open,
    NotSet,
    Set,
}

/// Every Firefox profile of this person that has been used.
pub fn profiles() -> Vec<PathBuf> {
    if !cfg!(target_os = "linux") || !Path::new(TOOL).exists() {
        return vec![];
    }
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else { return vec![] };
    let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    let roots = [config.unwrap_or_else(|| home.join(".config")).join("mozilla/firefox"), home.join(".mozilla/firefox")];
    roots.iter().flat_map(|r| profiles_in(r)).collect()
}

fn profiles_in(root: &Path) -> Vec<PathBuf> {
    let list = std::fs::read_to_string(root.join("profiles.ini")).unwrap_or_default();
    // An absolute path replaces the root when joined.
    list.lines()
        .filter_map(|l| l.strip_prefix("Path="))
        .map(|p| root.join(p.trim()))
        .filter(|p| p.join("cert9.db").exists())
        .collect()
}

fn modules(profile: &Path) -> String {
    std::fs::read_to_string(profile.join("pkcs11.txt")).unwrap_or_default()
}

fn has(profile: &Path, module: &Path) -> bool {
    modules(profile).contains(&*module.to_string_lossy())
}

/// Firefox leaves a link named "lock" that ends in its process number.
fn is_open(profile: &Path) -> bool {
    std::fs::read_link(profile.join("lock"))
        .ok()
        .and_then(|l| l.to_string_lossy().rsplit('+').next().and_then(|n| n.parse::<u32>().ok()))
        .is_some_and(|n| Path::new(&format!("/proc/{n}")).exists())
}

pub fn look(profiles: &[PathBuf], module: &Path) -> Firefox {
    if profiles.is_empty() {
        Firefox::NotFound
    } else if module.exists() && profiles.iter().all(|p| has(p, module)) {
        Firefox::Set
    } else if profiles.iter().any(|p| is_open(p)) {
        Firefox::Open
    } else {
        Firefox::NotSet
    }
}

pub fn set_up(profiles: &[PathBuf], module: &Path) -> Result<(), String> {
    for p in profiles.iter().filter(|p| !has(p, module)) {
        closed(p)?;
        // An entry of ours that points to an old place.
        drop_entries(p)?;
        tool(p, &["-add".as_ref(), NAME.as_ref(), "-libfile".as_ref(), module.as_os_str()])?;
        if !has(p, module) {
            return Err("Firefox didn't keep the change".into());
        }
    }
    Ok(())
}

pub fn remove(profiles: &[PathBuf], module: &Path) -> Result<(), String> {
    for p in profiles.iter().filter(|p| has(p, module)) {
        closed(p)?;
        drop_entries(p)?;
        if has(p, module) {
            return Err("Firefox lists the module under another name. Remove it there, under Security Devices".into());
        }
    }
    Ok(())
}

fn drop_entries(profile: &Path) -> Result<(), String> {
    for name in [NAME, OLD_NAME] {
        let list = modules(profile);
        if list.lines().any(|l| l.strip_prefix("name=").is_some_and(|n| n.trim_matches('"') == name)) {
            tool(profile, &["-delete".as_ref(), name.as_ref()])?;
        }
    }
    Ok(())
}

fn closed(profile: &Path) -> Result<(), String> {
    if is_open(profile) { Err("Close Firefox first, then try again".into()) } else { Ok(()) }
}

fn tool(profile: &Path, args: &[&std::ffi::OsStr]) -> Result<(), String> {
    let mut place = std::ffi::OsString::from("sql:");
    place.push(profile);
    let out = Command::new(TOOL)
        .arg("-force")
        .arg("-dbdir")
        .arg(place)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Couldn't change Firefox: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let last = said.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no reason given");
    Err(format!("Couldn't change Firefox: {}", last.trim()))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// On a made-up Firefox folder, never the person's own.
    #[test]
    fn adds_and_removes_the_module() {
        let root = std::env::temp_dir().join(format!("card-bridge-firefox-test-{}", std::process::id()));
        let used = root.join("abc.default-release");
        std::fs::create_dir_all(&used).unwrap();
        std::fs::create_dir_all(root.join("never-used")).unwrap();
        std::fs::write(root.join("profiles.ini"), "[Profile0]\nPath=abc.default-release\n[Profile1]\nPath=never-used\n").unwrap();
        assert!(profiles_in(&root).is_empty());
        tool(&used, &["-create".as_ref()]).unwrap();
        let list = profiles_in(&root);
        assert_eq!(list, [used.clone()]);

        // Any PKCS#11 library will do; this one is part of the same package.
        let module = root.join("module.so");
        assert_eq!(look(&list, &module), Firefox::NotSet);
        std::fs::copy("/usr/lib/libnssckbi.so", &module).unwrap();
        let lock = used.join("lock");
        std::os::unix::fs::symlink(format!("127.0.1.1:+{}", std::process::id()), &lock).unwrap();
        assert_eq!(look(&list, &module), Firefox::Open);
        assert!(set_up(&list, &module).unwrap_err().contains("Close Firefox"));
        std::fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink("127.0.1.1:+4294967295", &lock).unwrap();
        assert_eq!(look(&list, &module), Firefox::NotSet);

        set_up(&list, &module).unwrap();
        assert_eq!(look(&list, &module), Firefox::Set);
        // Moved: the old entry makes way for the new one.
        let moved = root.join("moved.so");
        std::fs::copy(&module, &moved).unwrap();
        set_up(&list, &moved).unwrap();
        assert!(has(&used, &moved) && !has(&used, &module));
        remove(&list, &moved).unwrap();
        assert_eq!(look(&list, &moved), Firefox::NotSet);
        // Set up before the program got its new name: still counts, still removable.
        tool(&used, &["-add".as_ref(), OLD_NAME.as_ref(), "-libfile".as_ref(), moved.as_os_str()]).unwrap();
        assert_eq!(look(&list, &moved), Firefox::Set);
        remove(&list, &moved).unwrap();
        assert_eq!(look(&list, &moved), Firefox::NotSet);
        std::fs::remove_dir_all(root).unwrap();
    }
}

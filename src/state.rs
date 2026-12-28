//! What the window, the reader watcher and the local API all share.

use crate::words;
use bridge_core::crypto::Algorithm;
use bridge_core::readers::{CardState, Reader, Scanner};
use bridge_core::store::Settings;
use bridge_core::{readers, CertInfo, Error};
use limitless_ui::prelude::Waker;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

pub const APPROVAL_TIME: Duration = Duration::from_secs(120);

pub struct Shared {
    inner: Mutex<Inner>,
    wake: Condvar,
    /// Has the window look at the news. Unset until there is a window.
    window: OnceLock<Waker>,
    /// An app needs an answer, so the window should come forward.
    calling: AtomicBool,
}

pub struct Inner {
    pub settings: Settings,
    pub readers: Vec<Reader>,
    pub problem: Option<Error>,
    pub scanned: bool,
    pub pending: Vec<Pending>,
    pub server: Server,
    /// A message the window has yet to show, and whether it is good news.
    pub toast: Option<(String, bool)>,
    next_id: u64,
    look_again: bool,
    /// While the computer is being made ready for card readers.
    pub fixing: bool,
}

pub enum Server {
    Off,
    On(u16),
    Failed(String),
}

/// A signature another app is waiting for.
#[derive(Clone)]
pub struct Pending {
    pub id: u64,
    pub app: String,
    pub reason: String,
    pub reader: String,
    pub cert: CertInfo,
    pub alg: Algorithm,
    pub digest: Vec<u8>,
    pub asked: Instant,
    pub busy: bool,
    pub error: Option<String>,
    pub reply: Sender<Result<Vec<u8>, Refusal>>,
}

#[derive(Debug, Clone)]
pub enum Refusal {
    Declined,
    Card(Error),
}

impl Shared {
    pub fn new(settings: Settings) -> Arc<Self> {
        Arc::new(Shared {
            inner: Mutex::new(Inner {
                settings,
                readers: vec![],
                problem: None,
                scanned: false,
                pending: vec![],
                server: Server::Off,
                toast: None,
                next_id: 1,
                look_again: false,
                fixing: false,
            }),
            wake: Condvar::new(),
            window: OnceLock::new(),
            calling: AtomicBool::new(false),
        })
    }

    pub fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn attach(&self, window: Waker) {
        let _ = self.window.set(window);
    }

    /// Has the window show what changed.
    pub fn repaint(&self) {
        if let Some(w) = self.window.get() {
            w.wake();
        }
    }

    /// Brings the window forward when an app needs an answer.
    pub fn call_person(&self) {
        self.calling.store(true, Ordering::Release);
        self.repaint();
    }

    /// Whether `call_person` was used since the last time this was asked.
    pub fn take_call(&self) -> bool {
        self.calling.swap(false, Ordering::AcqRel)
    }

    /// Re-reads every card, for example after a PIN was used.
    pub fn look_again(&self) {
        self.lock().look_again = true;
        self.wake.notify_all();
    }

    pub fn toast(&self, text: impl Into<String>, ok: bool) {
        self.lock().toast = Some((text.into(), ok));
        self.repaint();
    }

    /// Changes the settings and saves them.
    pub fn change<R>(&self, f: impl FnOnce(&mut Settings) -> R) -> R {
        let mut g = self.lock();
        let r = f(&mut g.settings);
        if let Err(e) = g.settings.save() {
            g.toast = Some((words::error(&e), false));
        }
        drop(g);
        self.repaint();
        r
    }

    pub fn log(&self, who: &str, what: impl Into<String>, ok: bool) {
        self.change(|s| s.log(who, what, ok));
    }

    pub fn scan_once(&self, scanner: &mut Scanner) {
        {
            let mut g = self.lock();
            if std::mem::take(&mut g.look_again) {
                scanner.forget();
            }
        }
        let scan = scanner.scan();
        let mut g = self.lock();
        g.readers = scan.readers;
        g.problem = scan.problem;
        g.scanned = true;
        drop(g);
        self.repaint();
    }

    pub fn watch_readers(self: &Arc<Self>) {
        let me = self.clone();
        std::thread::spawn(move || {
            let mut scanner = Scanner::default();
            loop {
                me.scan_once(&mut scanner);
                let g = me.lock();
                if !g.look_again {
                    let _ = me.wake.wait_timeout(g, Duration::from_millis(1500));
                }
            }
        });
    }

    /// Queues a signature for the person to approve. An app gets one at a time.
    pub fn ask(&self, mut p: Pending) -> Option<u64> {
        let mut g = self.lock();
        if g.pending.iter().any(|x| x.app == p.app) {
            return None;
        }
        p.id = g.next_id;
        g.next_id += 1;
        let id = p.id;
        g.pending.push(p);
        drop(g);
        self.call_person();
        Some(id)
    }

    /// Drops a request nobody answered. False if it's being signed right now.
    pub fn give_up(&self, id: u64) -> bool {
        let mut g = self.lock();
        if g.pending.iter().any(|p| p.id == id && p.busy) {
            return false;
        }
        g.pending.retain(|p| p.id != id);
        drop(g);
        self.repaint();
        true
    }

    pub fn decline(&self, id: u64) {
        let mut g = self.lock();
        let Some(i) = g.pending.iter().position(|p| p.id == id) else { return };
        let p = g.pending.remove(i);
        drop(g);
        let _ = p.reply.send(Err(Refusal::Declined));
        self.log(&p.app, "Odbili ste potpis", false);
    }

    pub fn approve(self: &Arc<Self>, id: u64, pin: zeroize::Zeroizing<String>) {
        let p = {
            let mut g = self.lock();
            let Some(p) = g.pending.iter_mut().find(|p| p.id == id && !p.busy) else { return };
            p.busy = true;
            p.error = None;
            p.clone()
        };
        let me = self.clone();
        std::thread::spawn(move || {
            let r = readers::sign_digest(&p.reader, &p.cert.der, &pin, p.alg, &p.digest);
            me.look_again();
            let mut g = me.lock();
            // A mistyped PIN or a card pulled out can be put right; the app keeps waiting.
            if let Err(e @ (Error::WrongPin(_) | Error::PinFormat | Error::CardRemoved | Error::CardBusy)) = &r {
                if let Some(q) = g.pending.iter_mut().find(|q| q.id == id) {
                    q.busy = false;
                    q.error = Some(words::error(e));
                }
                drop(g);
                me.repaint();
                return;
            }
            g.pending.retain(|q| q.id != id);
            drop(g);
            match &r {
                Ok(_) => me.log(&p.app, format!("Potpisano: {}", p.reason), true),
                Err(e) => me.log(&p.app, format!("Potpisivanje nije uspelo: {}", words::error(e)), false),
            }
            let _ = p.reply.send(r.map_err(Refusal::Card));
        });
    }
}

impl Inner {
    /// Every readable certificate with the reader it is in.
    pub fn certs(&self) -> impl Iterator<Item = (&Reader, &CertInfo)> {
        self.readers.iter().flat_map(|r| {
            let certs: &[CertInfo] = match &r.card {
                CardState::Ready(v) => &v.certs,
                _ => &[],
            };
            certs.iter().map(move |c| (r, c))
        })
    }
}

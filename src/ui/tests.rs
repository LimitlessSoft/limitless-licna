//! Clicks through the real window, and calls the real local API, against a
//! practice card in a temporary folder.

use super::*;
use crate::api;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bridge_core::store::{self, Settings};
use limitless_ui::prelude::{Action, Key, Point, WidgetBase};
use limitless_ui::ui::widget::WidgetClone;
use seen::Kind;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;

/// The window, drawn in memory instead of on a screen.
struct Screen {
    app: App,
    out: Offscreen,
}

impl Screen {
    /// Lets one frame pass: news from other threads, timers, layout, drawing.
    fn step(&mut self) {
        let now = Instant::now();
        self.out.advance(now);
        let (w, h) = (SIZE.0 as u32, SIZE.1 as u32);
        self.out.render(Backend::Cpu, &self.app.window(), w, h, 1.0, now).unwrap();
    }

    /// What gets the mouse: the dialog that is open, or else the page.
    fn top(&self) -> Box<dyn Widget> {
        match (&*self.app.0.approval.borrow(), &*self.app.0.dialog.borrow()) {
            (Some(a), _) => a.window().clone_box(),
            (None, Some(d)) => d.window().clone_box(),
            _ => self.app.0.root.clone_box(),
        }
    }

    /// Everything with a name in what gets the mouse, in the order it was made.
    fn on_screen(&self) -> Vec<(Kind, String, Box<dyn Widget>)> {
        fn walk(w: &dyn Widget, all: &mut HashSet<*const WidgetBase>) {
            all.insert(w.base());
            if let Some(c) = w.as_container() {
                c.children().for_each(|w| walk(w, all));
            }
        }
        let mut there = HashSet::new();
        walk(&*self.top(), &mut there);
        seen::ALL.with(|a| {
            let a = a.borrow();
            let here = a.iter().filter(|s| there.contains(&(s.widget.base() as *const _)));
            here.map(|s| (s.kind, (s.name)(), s.widget.clone_box())).collect()
        })
    }

    fn texts(&self) -> Vec<String> {
        let mut all: Vec<_> = self.on_screen().into_iter().map(|(_, name, _)| name).collect();
        all.extend(Toast::find(&self.app.window(), "toast").map(|t| t.text()));
        all
    }

    /// The first of a kind with this name, scrolled to where it can be clicked.
    fn find(&mut self, kind: Kind, name: &str) -> Box<dyn Widget> {
        let hit = self.on_screen().into_iter().find(|(k, n, _)| *k == kind && n == name);
        let Some((.., w)) = hit else { panic!("no {kind:?} {name}\non screen: {:#?}", self.texts()) };
        self.app.0.scroll.scroll_into_view(&*w);
        self.step();
        w
    }

    /// A click in the middle of it, through whatever is on top there.
    fn press(&mut self, kind: Kind, name: &str) {
        self.step();
        let r = self.find(kind, name).rect();
        let at = Point::new(r.x + r.w.min(100.0) / 2.0, r.y + r.h / 2.0);
        let mut todo: Vec<Action> = vec![];
        self.top().click(at, at, &mut todo);
        assert!(!todo.is_empty(), "nothing to click at {name}");
        todo.into_iter().for_each(|f| f());
        self.step();
    }

    fn click(&mut self, name: &str) {
        self.press(Kind::Control, name);
    }

    /// One key at a time, to whatever has the keyboard after clicking the box.
    fn type_in(&mut self, name: &str, text: &str) {
        self.press(Kind::Field, name);
        let field = self.find(Kind::Field, name);
        assert!(field.has_focus(), "{name} didn't take the keyboard");
        for c in text.chars() {
            field.key(&Key::Text(c.into()));
        }
        self.step();
    }

    /// Lets time pass until a text is on screen; card work happens on other threads.
    fn wait(&mut self, text: &str) {
        for _ in 0..400 {
            self.step();
            if self.texts().iter().any(|t| t.contains(text)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        panic!("never saw: {text}\non screen: {:#?}", self.texts());
    }
}

struct Client {
    port: u16,
    key: String,
}

impl Client {
    fn call(&self, method: &str, path: &str, extra: &str, body: &str) -> (u16, Value) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let auth = if self.key.is_empty() { String::new() } else { format!("Authorization: Bearer {}\r\n", self.key) };
        let host = if extra.contains("Host:") { String::new() } else { format!("Host: 127.0.0.1:{}\r\n", self.port) };
        write!(
            s,
            "{method} {path} HTTP/1.1\r\n{host}{auth}{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut all = String::new();
        s.read_to_string(&mut all).unwrap();
        let status = all.split(' ').nth(1).unwrap().parse().unwrap();
        let body = all.split_once("\r\n\r\n").unwrap().1;
        (status, serde_json::from_str(body).unwrap_or(Value::Null))
    }
}

#[test]
fn the_whole_program() {
    let home = std::env::temp_dir().join(format!("card-bridge-test-{}", std::process::id()));
    std::env::set_var("CARD_BRIDGE_HOME", &home);
    std::env::set_var(readers::PRACTICE_ONLY, "1");

    let shared = Shared::new(Settings::load());
    shared.watch_readers();
    api::start(&shared);
    let port = match shared.lock().server {
        Server::On(p) => p,
        _ => panic!("the API didn't start"),
    };
    crate::find_font();
    let out = Offscreen::new(Text::load_default().unwrap());
    let mut h = Screen { app: App::new(shared.clone()), out };

    // My card: wrong PIN, right PIN.
    h.wait("3 PIN tries left");
    h.click("Check PIN");
    h.type_in("PIN", "99ab99");
    h.click("Check");
    h.wait("Wrong PIN. 2 tries left.");
    h.type_in("PIN", "1234");
    h.click("Check");
    h.wait("PIN is right");
    h.wait("3 PIN tries left");

    // Connected apps: make a key through the window.
    h.click("Connected apps");
    h.click("Connect an app");
    h.type_in("Name", "Test app");
    h.type_in("Website address, if it runs in a browser", "https://portal.example/");
    h.click("Create key");
    h.wait("Key for Test app");
    let key = h.texts().into_iter().find(|t| t.starts_with("cb_")).unwrap();
    h.click("Done");
    let saved = std::fs::read_to_string(store::folder().join("settings.json")).unwrap();
    assert!(!saved.contains(&key), "the key itself must not be stored");

    // The API's locks.
    let me = Client { port, key };
    let nobody = Client { port, key: String::new() };
    let stranger = Client { port, key: "cb_wrong".into() };
    assert_eq!(nobody.call("GET", "/v1/status", "", "").0, 200);
    assert_eq!(nobody.call("GET", "/v1/certificates", "", "").0, 401);
    assert_eq!(stranger.call("GET", "/v1/certificates", "", "").0, 401);
    assert_eq!(me.call("GET", "/v1/certificates", "Host: evil.example\r\n", "").0, 403);
    assert_eq!(me.call("GET", "/v1/certificates", "Origin: https://evil.example\r\n", "").0, 403);
    assert_eq!(me.call("GET", "/v1/certificates", "Origin: https://portal.example\r\n", "").0, 200);
    assert_eq!(nobody.call("OPTIONS", "/v1/sign", "Origin: https://portal.example\r\n", "").0, 200);
    assert_eq!(me.call("GET", "/v1/nothing", "", "").0, 404);
    assert_eq!(me.call("GET", "/v1/sign", "", "").0, 405);
    assert_eq!(me.call("POST", "/v1/sign", "", "{oops").0, 400);
    let missing = json!({ "certificate_id": "00", "data": "aGk=" }).to_string();
    assert_eq!(me.call("POST", "/v1/sign", "", &missing).0, 404);

    let (_, list) = me.call("GET", "/v1/certificates", "", "");
    let list = list["certificates"].as_array().unwrap().clone();
    assert_eq!(list.len(), 2);
    assert_eq!(me.call("GET", "/v1/readers", "", "").1["readers"][0]["card"], "ready");

    // Every signature type: ask, approve in the window, check the result.
    let me = Arc::new(me);
    for (n, (name, _)) in Algorithm::ALL.iter().enumerate() {
        let id = list[n % 2]["id"].clone();
        let reason = format!("Contract {n}");
        let ask = json!({ "certificate_id": id, "algorithm": name, "data": "aGVsbG8=", "reason": reason });
        let c = me.clone();
        let asking = std::thread::spawn(move || c.call("POST", "/v1/sign", "", &ask.to_string()));
        h.wait(&reason);
        if n == 0 {
            // A second request can't pile up, and a typo doesn't end the first.
            let again = json!({ "certificate_id": id, "data": "aGk=" }).to_string();
            assert_eq!(me.call("POST", "/v1/sign", "", &again).0, 429);
            h.type_in("PIN", "1111");
            h.click("Approve and sign");
            h.wait("Wrong PIN. 2 tries left.");
        }
        h.type_in("PIN", "1234");
        h.click("Approve and sign");
        for _ in 0..400 {
            if asking.is_finished() {
                break;
            }
            h.step();
            std::thread::sleep(Duration::from_millis(15));
        }
        let (status, r) = asking.join().unwrap();
        assert_eq!(status, 200, "{name}: {r}");
        let mut check = json!({ "certificate_id": id, "algorithm": name, "data": "aGVsbG8=", "signature": r["signature"] });
        assert_eq!(me.call("POST", "/v1/verify", "", &check.to_string()).1["signature_matches"], true);
        check["data"] = json!(B64.encode("other"));
        assert_eq!(me.call("POST", "/v1/verify", "", &check.to_string()).1["signature_matches"], false);
    }

    // Declining.
    let ask = json!({ "certificate_id": list[0]["id"], "data": "aGk=", "reason": "Unwanted" }).to_string();
    let c = me.clone();
    let asking = std::thread::spawn(move || c.call("POST", "/v1/sign", "", &ask));
    h.wait("Unwanted");
    h.click("Decline");
    let (status, r) = asking.join().unwrap();
    assert_eq!((status, r["error"]["code"].as_str()), (403, Some("declined")));

    // Activity has it all; then the app is removed and its key stops working.
    h.click("Activity");
    h.wait("Signed: Contract 5");
    h.wait("Signature declined by you");
    h.click("Connected apps");
    h.click("Remove");
    h.click("Remove app");
    assert_eq!(me.call("GET", "/v1/certificates", "", "").0, 401);

    // Signing test, then locking and resetting the practice card.
    h.click("My card");
    h.click("Try signing");
    h.type_in("PIN", "1234");
    h.click("Sign test text");
    h.wait("Test signature worked");
    h.click("Check PIN");
    for (pin, says) in [("0000", "2 tries left"), ("0001", "This is your last try"), ("0002", "locked after too many")] {
        h.type_in("PIN", pin);
        h.click("Check");
        h.wait(says);
    }
    h.click("Cancel");
    h.wait("PIN locked");
    readers::reset_practice().unwrap();
    shared.look_again();
    h.wait("3 PIN tries left");

    // Switching the connection off really closes the door.
    h.click("Connected apps");
    h.click("App connection");
    h.wait("No app can reach the card");
    std::thread::sleep(Duration::from_millis(300));
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());

    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn website_addresses() {
    use super::dialogs::tidy_origin;
    assert_eq!(tidy_origin(" "), Ok(None));
    assert_eq!(tidy_origin("https://A.example/"), Ok(Some("https://a.example".into())));
    assert!(tidy_origin("a.example").is_err());
    assert!(tidy_origin("https://a.example/page").is_err());
}

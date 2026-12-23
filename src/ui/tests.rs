//! Clicks through the real window, and calls the real local API, against a
//! practice card in a temporary folder.

use super::*;
use crate::{api, theme};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bridge_core::store::{self, Settings};
use egui_kittest::{kittest::{NodeT, Queryable}, Harness};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;

fn type_in(h: &mut Harness<'_, App>, label: &str, text: &str) {
    // A dialog re-centres when a message appears in it; let it settle.
    for _ in 0..3 {
        h.step();
    }
    let find = |h: &Harness<'_, App>| {
        h.get_all_by_label(label)
            .find(|n| matches!(n.accesskit_node().role(), Role::TextInput | Role::PasswordInput))
            .map(|n| n.rect().center())
    };
    let at = find(h).unwrap_or_else(|| panic!("no field {label}"));
    h.event(Event::PointerMoved(at));
    for pressed in [true, false] {
        h.event(Event::PointerButton { pos: at, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE });
    }
    h.step();
    h.event(Event::Text(text.into()));
    h.step();
}

fn click(h: &mut Harness<'_, App>, label: &str) {
    for _ in 0..3 {
        h.step();
    }
    h.get_by_role_and_label(Role::Button, label).click();
    h.step();
    h.step();
}

/// Steps until a text is on screen; card work happens on other threads.
fn wait(h: &mut Harness<'_, App>, text: &str) {
    for _ in 0..400 {
        h.step();
        if h.query_all_by_label_contains(text).next().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let seen: Vec<_> = h
        .query_all_by_label_contains("")
        .filter_map(|n| n.accesskit_node().label().or(n.accesskit_node().value()))
        .collect();
    panic!("never saw: {text}\non screen: {seen:#?}");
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
    let app = App::new(shared.clone(), None, "");
    let mut h = Harness::builder()
        .with_size(vec2(1080.0, 740.0))
        .build_ui_state(|ui, app: &mut App| app.draw(ui), app);
    theme::apply(&h.ctx);
    shared.attach(h.ctx.clone());

    // My card: wrong PIN, right PIN, change, lock, reset.
    wait(&mut h, "3 PIN tries left");
    click(&mut h, "Check PIN");
    type_in(&mut h, "PIN", "99ab99");
    click(&mut h, "Check");
    wait(&mut h, "Wrong PIN. 2 tries left.");
    type_in(&mut h, "PIN", "1234");
    click(&mut h, "Check");
    wait(&mut h, "PIN is right");
    wait(&mut h, "3 PIN tries left");

    click(&mut h, "Change PIN");
    type_in(&mut h, "Current PIN", "1234");
    type_in(&mut h, "New PIN", "24680");
    type_in(&mut h, "New PIN again", "24681");
    wait(&mut h, "The two new PINs are different.");
    click(&mut h, "Cancel");
    click(&mut h, "Change PIN");
    type_in(&mut h, "Current PIN", "1234");
    type_in(&mut h, "New PIN", "24680");
    type_in(&mut h, "New PIN again", "24680");
    click(&mut h, "Save new PIN");
    wait(&mut h, "PIN changed");
    assert!(readers::with_card(practice::READER, |c| c.verify_pin("24680")).is_ok());

    // Connected apps: make a key through the window.
    click(&mut h, "Connected apps");
    click(&mut h, "Connect an app");
    type_in(&mut h, "Name", "Test app");
    type_in(&mut h, "Website address, if it runs in a browser", "https://portal.example/");
    click(&mut h, "Create key");
    wait(&mut h, "Key for Test app");
    let key = h.get_by_label_contains("cb_").accesskit_node().value().unwrap();
    click(&mut h, "Done");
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
        wait(&mut h, &reason);
        if n == 0 {
            // A second request can't pile up, and a typo doesn't end the first.
            let again = json!({ "certificate_id": id, "data": "aGk=" }).to_string();
            assert_eq!(me.call("POST", "/v1/sign", "", &again).0, 429);
            type_in(&mut h, "PIN", "1111");
            click(&mut h, "Approve and sign");
            wait(&mut h, "Wrong PIN. 2 tries left.");
        }
        type_in(&mut h, "PIN", "24680");
        click(&mut h, "Approve and sign");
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
    wait(&mut h, "Unwanted");
    click(&mut h, "Decline");
    let (status, r) = asking.join().unwrap();
    assert_eq!((status, r["error"]["code"].as_str()), (403, Some("declined")));

    // Activity has it all; then the app is removed and its key stops working.
    click(&mut h, "Activity");
    wait(&mut h, "Signed: Contract 5");
    wait(&mut h, "Signature declined by you");
    click(&mut h, "Connected apps");
    click(&mut h, "Remove");
    click(&mut h, "Remove app");
    assert_eq!(me.call("GET", "/v1/certificates", "", "").0, 401);

    // Signing test, then locking and resetting the practice card.
    click(&mut h, "My card");
    h.get_all_by_role_and_label(Role::Button, "Try signing").next().unwrap().click();
    h.step();
    h.step();
    type_in(&mut h, "PIN", "24680");
    click(&mut h, "Sign test text");
    wait(&mut h, "Test signature worked");
    click(&mut h, "Check PIN");
    for (pin, says) in [("0000", "2 tries left"), ("0001", "This is your last try"), ("0002", "locked after too many")] {
        type_in(&mut h, "PIN", pin);
        click(&mut h, "Check");
        wait(&mut h, says);
    }
    click(&mut h, "Cancel");
    wait(&mut h, "PIN locked");
    readers::reset_practice().unwrap();
    shared.look_again();
    wait(&mut h, "3 PIN tries left");

    // Switching the connection off really closes the door.
    click(&mut h, "Connected apps");
    h.get_by_role_and_label(Role::Switch, "App connection").click();
    h.step();
    wait(&mut h, "No app can reach the card");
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

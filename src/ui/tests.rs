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
    h.wait("Preostalo pokušaja za PIN: 3");
    h.click("Proveri PIN");
    h.type_in("PIN", "99ab99");
    h.click("Proveri");
    h.wait("Preostalo pokušaja: 2.");
    h.type_in("PIN", "1234");
    h.click("Proveri");
    h.wait("PIN je ispravan");
    h.wait("Preostalo pokušaja za PIN: 3");

    // Connected apps: make a key through the window.
    h.click("Povezane aplikacije");
    h.click("Poveži aplikaciju");
    h.type_in("Ime", "Test app");
    h.type_in("Adresa sajta, ako radi u pregledaču", "https://portal.example/");
    h.click("Napravi ključ");
    h.wait("Ključ za aplikaciju Test app");
    let key = h.texts().into_iter().find(|t| t.starts_with("cb_")).unwrap();
    h.click("Gotovo");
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
            h.click("Odobri i potpiši");
            h.wait("Preostalo pokušaja: 2.");
        }
        h.type_in("PIN", "1234");
        h.click("Odobri i potpiši");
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
    h.click("Odbij");
    let (status, r) = asking.join().unwrap();
    assert_eq!((status, r["error"]["code"].as_str()), (403, Some("declined")));

    // Activity has it all; then the app is removed and its key stops working.
    h.click("Aktivnost");
    h.wait("Potpisano: Contract 5");
    h.wait("Odbili ste potpis");
    h.click("Povezane aplikacije");
    h.click("Ukloni");
    h.click("Ukloni aplikaciju");
    assert_eq!(me.call("GET", "/v1/certificates", "", "").0, 401);

    sign_a_document(&mut h, &home);

    // Signing test, then locking and resetting the practice card.
    h.click("Moja kartica");
    h.click("Probni potpis");
    h.type_in("PIN", "1234");
    h.click("Potpiši probni tekst");
    h.wait("Probni potpis je uspeo");
    h.click("Proveri PIN");
    for (pin, says) in [("0000", "Preostalo pokušaja: 2."), ("0001", "Ovo je poslednji pokušaj"), ("0002", "zaključan zbog previše")] {
        h.type_in("PIN", pin);
        h.click("Proveri");
        h.wait(says);
    }
    h.click("Otkaži");
    h.wait("PIN je zaključan");
    readers::reset_practice().unwrap();
    shared.look_again();
    h.wait("Preostalo pokušaja za PIN: 3");

    // Switching the connection off really closes the door.
    h.click("Povezane aplikacije");
    h.click("Veza sa aplikacijama");
    h.wait("Nijedna aplikacija ne može do kartice");
    std::thread::sleep(Duration::from_millis(300));
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());

    std::fs::remove_dir_all(home).unwrap();
}

/// Opens a PDF, puts a name, a text and a picture on it, moves them with the
/// mouse, and signs it.
fn sign_a_document(h: &mut Screen, home: &Path) {
    use bridge_documents::Document;
    let (from, to, photo) = (home.join("ugovor.pdf"), home.join("ugovor-potpisan.pdf"), home.join("potpis.png"));
    std::fs::write(&from, SAMPLE).unwrap();
    image::RgbImage::from_pixel(60, 30, [200, 0, 0].into()).save(&photo).unwrap();

    h.click("Potpisivanje");
    h.app.sign_file(photo.clone());
    h.wait("Ovaj fajl nije ispravan PDF");
    h.app.sign_file(from.clone());
    h.wait("Strana 1 od 2");
    h.click("Sledeća");
    h.wait("Strana 2 od 2");

    h.click("Potpis");
    h.type_in("Ime na potpisu", " Šćepan");
    h.click("Tekst");
    h.wait("Tekst na strani");
    h.click("Ukloni sa strane");
    h.app.add_picture(&photo);
    h.step();
    h.click("Ukloni papir");
    // The picture is on top and gets moved to the top left corner.
    let sheet = h.find(Kind::Field, "Strana");
    let r = sheet.rect();
    let zoom = r.w / 300.0;
    let ((x, y), size) = h.app.item(1);
    let at = Point::new(r.x + (x + size.0 / 2.0) * zoom, r.y + (y + size.1 / 2.0) * zoom);
    sheet.drag_start(at).unwrap()(Point::new(0.0, 0.0));
    assert_eq!(h.app.item(1).0, (0.0, 0.0));
    // Its corner makes it smaller.
    let at = Point::new(r.x + size.0 * zoom, r.y + size.1 * zoom);
    sheet.drag_start(at).unwrap()(Point::new(at.x - size.0 * zoom / 2.0, at.y));
    let small = h.app.item(1).1;
    assert!((small.0 - size.0 / 2.0).abs() < 1.0 && (small.0 / small.1 - 2.0).abs() < 0.01, "{small:?}");
    sheet.key(&Key::Right);
    assert_eq!(h.app.item(1).0, (1.0, 0.0));

    h.app.sign_to(to.clone());
    h.type_in("PIN", "1111");
    h.click("Potpiši");
    h.wait("Preostalo pokušaja: 2.");
    assert!(!to.exists());
    h.type_in("PIN", "1234");
    h.click("Potpiši");
    h.wait("Dokument je potpisan");
    let signed = std::fs::read(&to).unwrap();
    assert!(signed.starts_with(SAMPLE) && std::fs::read(&from).unwrap() == SAMPLE);
    let seen = Document::open(signed).unwrap().draw(1, 300.0).unwrap();
    let color = |x: usize, y: usize| &seen.rgba[(y * seen.width + x) * 4..][..3];
    assert_eq!(color(10, 10), [200, 0, 0]);
    assert_eq!(color(small.0 as usize + 6, 10), [255, 255, 255]);
    if let Some(keep) = std::env::var_os("CARD_BRIDGE_KEEP_SIGNED") {
        std::fs::copy(&to, keep).unwrap();
    }
    // The practice card's issuer is nobody's, but the document is whole.
    h.click("Proveri potpise");
    h.wait("Potpis nije potvrđen");
    h.wait("Dokument nije menjan posle potpisivanja.");
    h.wait("nije na državnoj listi Srbije");
    let mut changed = std::fs::read(&to).unwrap();
    let at = changed.windows(9).position(|w| w == b"0 300 400").unwrap();
    changed[at + 2] = b'2';
    std::fs::write(&to, changed).unwrap();
    h.click("Proveri ponovo");
    h.wait("Potpis ne važi");
    h.app.check_file(from.clone());
    h.wait("Dokument nije potpisan");
    h.app.check_file(photo.clone());
    h.wait("Ovaj fajl nije ispravan PDF");

    make_own_signature(h);
    h.click("Aktivnost");
    h.wait("Potpisan dokument ugovor.pdf");
}

/// Puts a signature together from parts, keeps it, and uses it.
fn make_own_signature(h: &mut Screen) {
    let kept = || bridge_documents::mine::load();
    h.click("Potpisivanje");
    h.click("Napravi svoj potpis");
    // It begins with the name on the card, each word a part of its own.
    h.wait("Moj potpis");
    h.type_in("Slova", "x");
    h.click("Potez");
    h.wait("Oblik poteza");
    let paper = h.find(Kind::Field, "Papir");
    paper.key(&Key::Right);
    h.click("Sačuvaj potpis");
    h.wait("Potpis je sačuvan");
    let first = kept();
    assert_eq!(first.len(), 1);
    assert!(first[0].parts.len() >= 2 && first[0].words().contains('x'), "{first:?}");

    // Changing it opens the same parts; giving up leaves it as it was.
    h.click("Izmeni");
    h.click("Slova");
    h.click("Odustani");
    assert_eq!(kept(), first);
    h.click("Izmeni");
    h.click("Sačuvaj potpis");
    assert_eq!(kept(), first);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(store::folder().join("signatures.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let home = store::folder();
    h.app.sign_file(home.join("ugovor.pdf"));
    h.wait("Strana 1 od 2");
    h.click("Dodaj");
    let (_, size) = h.app.item(0);
    assert!(size.0 > 10.0 && size.1 > 5.0, "{size:?}");
    h.click("Zatvori dokument");

    // Signing without a signature on the page: it follows the mouse until one
    // clicks where it goes. Text isn't a signature.
    let hold = |h: &mut Screen| {
        h.app.sign_file(home.join("ugovor.pdf"));
        h.wait("Strana 1 od 2");
        h.click("Tekst");
        h.click("Potpiši dokument…");
        h.wait("Kliknite na stranu gde ide vaš potpis");
        assert_eq!(h.app.item_words().len(), 1);
    };
    hold(h);
    h.click("Odustani");
    assert_eq!(h.app.item_words().len(), 1);
    h.click("Potpiši dokument…");
    h.press(Kind::Field, "Strana");
    assert_eq!(h.app.item_words()[1..], [first[0].words()]);
    h.wait("Potpisivanje dokumenta");
    h.click("Otkaži");
    h.click("Zatvori dokument");
    h.click("Obriši");
    h.click("Obriši potpis");
    assert!(kept().is_empty());

    // Without one of their own it is the name on the card, on the page they
    // turned to, with its middle where they clicked.
    hold(h);
    h.click("Sledeća");
    h.wait("Strana 2 od 2");
    let sheet = h.find(Kind::Field, "Strana");
    let r = sheet.rect();
    let zoom = r.w / 300.0;
    let at = Point::new(r.x + 120.0 * zoom, r.y + 90.0 * zoom);
    let mut todo: Vec<Action> = vec![];
    h.top().click(at, at, &mut todo);
    todo.into_iter().for_each(|f| f());
    assert_eq!(h.app.item_words()[1..], ["Practice Person (Documents)"]);
    let ((x, y), (w, tall)) = h.app.item(1);
    assert!((x + w / 2.0 - 120.0).abs() < 0.5 && (y + tall / 2.0 - 90.0).abs() < 0.5, "{x} {y} {w} {tall}");
    h.wait("Potpisivanje dokumenta");
    // Trying again keeps it there, and asks for no other.
    h.click("Otkaži");
    h.click("Potpiši dokument…");
    assert_eq!((h.app.item_words().len(), h.app.item(1).0), (2, (x, y)));
    h.type_in("PIN", "1234");
    h.click("Potpiši");
    h.wait("Dokument je potpisan");
    let bare = bridge_documents::Document::open(SAMPLE.to_vec()).unwrap().draw(1, 300.0).unwrap();
    let signed = std::fs::read(home.join("ugovor-potpisan.pdf")).unwrap();
    let signed = bridge_documents::Document::open(signed).unwrap().draw(1, 300.0).unwrap();
    let inked = |p: usize| signed.rgba[p * 4..][..4] != bare.rgba[p * 4..][..4];
    let (mut left, mut right) = (f32::MAX, 0.0_f32);
    for p in (0..signed.rgba.len() / 4).filter(|p| inked(*p)) {
        let (px, py) = ((p % signed.width) as f32, (p / signed.width) as f32);
        assert!(py >= y - 1.0 && py <= y + tall + 1.0, "{px} {py}");
        (left, right) = (left.min(px), right.max(px));
    }
    assert!(left >= x - 1.0 && right <= x + w + 1.0 && right - left > w * 0.8, "{left} {right}");
}

const SAMPLE: &[u8] = b"%PDF-1.4
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj
2 0 obj<</Type/Pages/Kids[3 0 R 4 0 R]/Count 2/MediaBox[0 0 300 400]>>endobj
3 0 obj<</Type/Page/Parent 2 0 R>>endobj
4 0 obj<</Type/Page/Parent 2 0 R>>endobj
xref
0 5
0000000000 65535 f 
0000000009 00000 n 
0000000052 00000 n 
0000000129 00000 n 
0000000170 00000 n 
trailer<</Size 5/Root 1 0 R>>
startxref
211
%%EOF
";

#[test]
fn website_addresses() {
    use super::dialogs::tidy_origin;
    assert_eq!(tidy_origin(" "), Ok(None));
    assert_eq!(tidy_origin("https://A.example/"), Ok(Some("https://a.example".into())));
    assert!(tidy_origin("a.example").is_err());
    assert!(tidy_origin("https://a.example/page").is_err());
}

//! The local web API. It listens only on this computer, every app needs a key,
//! and nothing is signed until the person approves it with their PIN.

use crate::state::{Pending, Refusal, Server, Shared, APPROVAL_TIME};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bridge_core::cert::Validity;
use bridge_core::crypto::{self, Algorithm};
use bridge_core::{CertInfo, Error};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response};

const PORTS: std::ops::RangeInclusive<u16> = 8732..=8741;
const MAX_BODY: u64 = 15 * 1024 * 1024;
const MAX_CALLS: usize = 24;

static RUNNING: Mutex<Option<Arc<tiny_http::Server>>> = Mutex::new(None);

type Fail = (u16, &'static str, String);

pub fn start(shared: &Arc<Shared>) {
    let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
    if running.is_some() {
        return;
    }
    let mut last = String::new();
    for port in PORTS {
        match tiny_http::Server::http(("127.0.0.1", port)) {
            Ok(s) => {
                let server = Arc::new(s);
                *running = Some(server.clone());
                shared.lock().server = Server::On(port);
                let shared = shared.clone();
                std::thread::spawn(move || serve(&server, &shared, port));
                return;
            }
            Err(e) => last = e.to_string(),
        }
    }
    shared.lock().server = Server::Failed(last);
}

pub fn stop(shared: &Shared) {
    if let Some(s) = RUNNING.lock().unwrap_or_else(|e| e.into_inner()).take() {
        s.unblock();
    }
    shared.lock().server = Server::Off;
}

fn serve(server: &tiny_http::Server, shared: &Arc<Shared>, port: u16) {
    let calls = Arc::new(AtomicUsize::new(0));
    for req in server.incoming_requests() {
        if calls.fetch_add(1, Ordering::SeqCst) >= MAX_CALLS {
            calls.fetch_sub(1, Ordering::SeqCst);
            send(req, 503, &fail_body("busy", "Too many requests at once."), None);
            continue;
        }
        let (shared, calls) = (shared.clone(), calls.clone());
        std::thread::spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| answer(req, &shared, port)));
            calls.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn header(req: &Request, name: &'static str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str().to_owned())
}

fn fail_body(code: &str, message: &str) -> Value {
    json!({ "error": { "code": code, "message": message } })
}

fn send(req: Request, status: u16, body: &Value, origin: Option<&str>) {
    let mut r = Response::from_string(body.to_string()).with_status_code(status);
    let mut add = |k: &str, v: &str| {
        if let Ok(h) = Header::from_bytes(k, v) {
            r.add_header(h);
        }
    };
    add("Content-Type", "application/json");
    add("Cache-Control", "no-store");
    if let Some(o) = origin {
        add("Access-Control-Allow-Origin", o);
        add("Vary", "Origin");
        add("Access-Control-Allow-Headers", "Authorization, Content-Type");
        add("Access-Control-Allow-Methods", "GET, POST");
        add("Access-Control-Allow-Private-Network", "true");
    }
    let _ = req.respond(r);
}

fn answer(mut req: Request, shared: &Arc<Shared>, port: u16) {
    // A web page can point its own name at this computer; such calls carry that name.
    let host = header(&req, "Host").unwrap_or_default();
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return send(req, 403, &fail_body("bad_host", "Call this service as 127.0.0.1."), None);
    }
    let origin = header(&req, "Origin");
    let known = origin
        .clone()
        .filter(|o| shared.lock().settings.apps.iter().any(|a| a.origin.as_ref() == Some(o)));
    if origin.is_some() && known.is_none() {
        return send(req, 403, &fail_body("unknown_website", "This website isn't connected in Lična."), None);
    }
    if *req.method() == Method::Options {
        return send(req, 200, &json!({}), known.as_deref());
    }
    let (status, body) = match route(&mut req, shared, origin.as_deref()) {
        Ok(v) => (200, v),
        Err((status, code, message)) => (status, fail_body(code, &message)),
    };
    send(req, status, &body, known.as_deref());
}

fn route(req: &mut Request, shared: &Arc<Shared>, origin: Option<&str>) -> Result<Value, Fail> {
    let path = req.url().split('?').next().unwrap_or("").to_owned();
    let get = *req.method() == Method::Get;
    let post = *req.method() == Method::Post;
    if path == "/v1/status" && get {
        return Ok(json!({ "name": "Lična", "version": env!("CARGO_PKG_VERSION"), "ready": true }));
    }
    let app = sign_in(req, shared, origin)?;
    match path.as_str() {
        "/v1/readers" if get => Ok(list_readers(shared)),
        "/v1/certificates" if get => {
            let g = shared.lock();
            let list: Vec<_> = g.certs().map(|(r, c)| cert_json(c, &r.name)).collect();
            Ok(json!({ "certificates": list }))
        }
        "/v1/sign" if post => sign(&app, read_body(req)?, shared),
        "/v1/verify" if post => verify(read_body(req)?, shared),
        "/v1/status" | "/v1/readers" | "/v1/certificates" | "/v1/sign" | "/v1/verify" => {
            Err((405, "wrong_method", "Use GET to read and POST to sign or verify.".into()))
        }
        _ => Err((404, "not_found", "There is nothing at this address.".into())),
    }
}

fn sign_in(req: &Request, shared: &Shared, origin: Option<&str>) -> Result<String, Fail> {
    let no = |m: &str| -> Fail { (401, "unauthorized", m.into()) };
    let auth = header(req, "Authorization").ok_or_else(|| no("Send the app's key as a Bearer token."))?;
    let key = auth.strip_prefix("Bearer ").ok_or_else(|| no("Send the app's key as a Bearer token."))?;
    let mut g = shared.lock();
    let app = g.settings.find_app(key.trim()).ok_or_else(|| no("This key isn't known."))?;
    if origin.is_some() && app.origin.as_deref() != origin {
        return Err(no("This key belongs to a different website."));
    }
    app.last_used = Some(chrono::Utc::now().timestamp());
    Ok(app.name.clone())
}

fn read_body<T: serde::de::DeserializeOwned>(req: &mut Request) -> Result<T, Fail> {
    let mut b = Vec::new();
    req.as_reader()
        .take(MAX_BODY + 1)
        .read_to_end(&mut b)
        .map_err(|e| (400, "bad_request", e.to_string()))?;
    if b.len() as u64 > MAX_BODY {
        return Err((413, "too_large", "Send a digest instead of a file this big.".into()));
    }
    serde_json::from_slice(&b).map_err(|e| (400, "bad_request", e.to_string()))
}

fn list_readers(shared: &Shared) -> Value {
    use bridge_core::readers::CardState::*;
    let g = shared.lock();
    let list: Vec<_> = g
        .readers
        .iter()
        .map(|r| {
            let (state, tries) = match &r.card {
                Empty => ("empty", None),
                Ready(v) => ("ready", v.tries_left),
                Problem(_) => ("unreadable", None),
            };
            json!({ "name": r.name, "card": state, "pin_tries_left": tries })
        })
        .collect();
    json!({ "readers": list })
}

fn cert_json(c: &CertInfo, reader: &str) -> Value {
    let time = |t| chrono::DateTime::from_timestamp(t, 0).map(|d| d.to_rfc3339());
    json!({
        "id": c.id,
        "reader": reader,
        "purpose": if c.slot == bridge_core::card::KeySlot::Exchange { "authentication" } else { "signature" },
        "subject": c.subject_full,
        "issuer": c.issuer,
        "serial": c.serial,
        "not_before": time(c.not_before),
        "not_after": time(c.not_after),
        "valid_now": matches!(c.validity(), Validity::Valid { .. }),
        "can_sign": c.key_fid.is_some(),
        "certificate": B64.encode(&c.der),
    })
}

#[derive(Deserialize)]
struct SignCall {
    certificate_id: String,
    #[serde(default)]
    algorithm: Option<String>,
    data: Option<String>,
    digest: Option<String>,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct VerifyCall {
    certificate_id: Option<String>,
    certificate: Option<String>,
    #[serde(default)]
    algorithm: Option<String>,
    data: Option<String>,
    digest: Option<String>,
    signature: String,
}

fn decode(what: &str, b64: &str) -> Result<Vec<u8>, Fail> {
    B64.decode(b64).map_err(|_| (400, "bad_request", format!("\"{what}\" isn't valid base64.")))
}

fn algorithm(name: Option<&str>) -> Result<Algorithm, Fail> {
    let name = name.unwrap_or("RS256");
    Algorithm::from_name(name)
        .ok_or_else(|| (400, "bad_algorithm", format!("\"{name}\" isn't one of RS256, RS384, RS512, PS256, PS384, PS512.")))
}

fn digest_of(alg: Algorithm, data: Option<&str>, digest: Option<&str>) -> Result<Vec<u8>, Fail> {
    match (data, digest) {
        (Some(d), None) => Ok(alg.hash().digest(&decode("data", d)?)),
        (None, Some(d)) => {
            let d = decode("digest", d)?;
            if d.len() == alg.hash().len() {
                Ok(d)
            } else {
                Err((400, "bad_request", format!("\"digest\" must be {} bytes for {}.", alg.hash().len(), alg.name())))
            }
        }
        _ => Err((400, "bad_request", "Send either \"data\" or \"digest\".".into())),
    }
}

/// Shortens text from another app and strips anything that could disguise it.
fn tidy(s: &str, max: usize) -> String {
    let hidden = |c: char| {
        c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
    };
    let clean: String = s.chars().map(|c| if hidden(c) { ' ' } else { c }).collect();
    let clean = clean.trim();
    if clean.chars().count() > max {
        clean.chars().take(max).collect::<String>() + "…"
    } else {
        clean.to_owned()
    }
}

fn sign(app: &str, call: SignCall, shared: &Arc<Shared>) -> Result<Value, Fail> {
    let alg = algorithm(call.algorithm.as_deref())?;
    let digest = digest_of(alg, call.data.as_deref(), call.digest.as_deref())?;
    let (reader, cert) = {
        let g = shared.lock();
        let hit = g.certs().find(|(_, c)| c.id == call.certificate_id);
        let (r, c) = hit.ok_or((404, "no_certificate", "That certificate isn't on any card in a reader.".to_string()))?;
        (r.name.clone(), c.clone())
    };
    if cert.key_fid.is_none() {
        return Err((409, "no_key", Error::NoKey.to_string()));
    }
    let reason = tidy(&call.reason, 160);
    let (reply, wait) = mpsc::channel();
    let asked = Pending {
        id: 0,
        app: app.to_owned(),
        reason: if reason.is_empty() { "No reason given".into() } else { reason },
        reader,
        cert: cert.clone(),
        alg,
        digest,
        asked: Instant::now(),
        busy: false,
        error: None,
        reply,
    };
    let id = shared
        .ask(asked)
        .ok_or((429, "already_waiting", "This app already has a request waiting for approval.".to_string()))?;
    let answer = match wait.recv_timeout(APPROVAL_TIME) {
        Ok(a) => a,
        Err(_) if shared.give_up(id) => {
            shared.log(app, "Signature request ran out of time", false);
            return Err((408, "timed_out", "Nobody approved the request in time.".into()));
        }
        // The card is signing at this very moment; let it finish.
        Err(_) => wait.recv_timeout(Duration::from_secs(30)).unwrap_or_else(|_| {
            shared.give_up(id);
            Err(Refusal::Card(Error::CardRemoved))
        }),
    };
    match answer {
        Ok(sig) => Ok(json!({
            "signature": B64.encode(sig),
            "algorithm": alg.name(),
            "certificate_id": cert.id,
            "certificate": B64.encode(&cert.der),
        })),
        Err(Refusal::Declined) => Err((403, "declined", "The person declined the request.".into())),
        Err(Refusal::Card(Error::PinBlocked)) => Err((423, "pin_locked", Error::PinBlocked.to_string())),
        Err(Refusal::Card(e)) => Err((502, "card_error", e.to_string())),
    }
}

fn verify(call: VerifyCall, shared: &Shared) -> Result<Value, Fail> {
    let alg = algorithm(call.algorithm.as_deref())?;
    let digest = digest_of(alg, call.data.as_deref(), call.digest.as_deref())?;
    let der = match (&call.certificate, &call.certificate_id) {
        (Some(c), _) => decode("certificate", c)?,
        (None, Some(id)) => {
            let g = shared.lock();
            let hit = g.certs().find(|(_, c)| c.id == *id).map(|(_, c)| c.der.clone());
            hit.ok_or((404, "no_certificate", "That certificate isn't on any card in a reader.".to_string()))?
        }
        _ => return Err((400, "bad_request", "Send \"certificate\" or \"certificate_id\".".into())),
    };
    let ok = crypto::verify(&der, alg, &digest, &decode("signature", &call.signature)?)
        .map_err(|e| (400, "bad_certificate", e.to_string()))?;
    // Says only that the maths fits, not that the certificate's issuer is trusted.
    Ok(json!({ "signature_matches": ok, "issuer_checked": false }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_tricks_in_reasons() {
        assert_eq!(tidy("Pay\u{202E}001\n", 50), "Pay 001");
        assert_eq!(tidy("abcdef", 3), "abc…");
    }
}

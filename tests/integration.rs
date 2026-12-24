//! `daemon::run` end to end against a mock server: the headless unlock socket, the
//! keeper socket and `GET /api/vault` on one loopback port. Every test also checks
//! the captured log for the secrets it handed the daemon (issue #83 "no secret in
//! logs").

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::{Deserializable, Kem, OpModeS, Serializable};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::PrivateKeyDer;
use rustls::{HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, SupportedProtocolVersion};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use url::Url;

use rb_keeperd::daemon::{self, Config};
use rb_keeperd::identity::Identity;
use rb_keeperd::tls;
use rb_keeperd::unlock::{comparison_code, hpke_info, RequestFields, Version, NONCE_MARKER, SUITE_V2};
use rb_keeperd::vault::{encrypt_for_tests, Format};

// Distinctive fixture secrets: none of them may ever appear in the log.
const TOKEN: &str = "fixture-device-token-7Qx9";
const PASSWORD: &str = "fixture-vault-password-Kz3";
const USER_VALUE: &str = "fixture-user-value-Mm1";
const PASS_VALUE: &str = "fixture-pass-value-Pp2";
const MEMO_VALUE: &str = "fixture-memo-value-Nn3";
const OTP_VALUE: &str = "fixture-otp-value-Oo4";
// Card fixtures, in the vault blob below. The 19-digit number and the CVV are markers
// for the log check as well.
const VISA_HOLDER: &str = "VISA HOLDER fixture-card-holder-Hh5";
const VISA_NUMBER: &str = "4000123498765432107";
const VISA_CVV: &str = "fixture-cvv-visa-Cc6";
const VISA_STREET: &str = "fixture-street-Bb7";
const VISA_ZIP: &str = "fixture-zip-Zz8";
const AMEX_NUMBER: &str = "340000000000009";
const AMEX_CVV: &str = "fixture-cvv-amex-Dd1";
const NOCVV_NUMBER: &str = "4000056655665556";
const OLD_NUMBER: &str = "4000777788889999111";
const CARD_MARKS: [&str; 9] =
    [VISA_HOLDER, VISA_NUMBER, VISA_CVV, VISA_STREET, VISA_ZIP, AMEX_NUMBER, AMEX_CVV, NOCVV_NUMBER, OLD_NUMBER];
const BOOT: &str = "6f1d2c3b-0000-4000-8000-00000000b007";

// An upper bound for things that must happen; a pass never waits it out. Generous
// because a 210k-round PBKDF2 on a loaded CI node took over 10 s.
const WAIT: Duration = Duration::from_secs(60);
const QUIET: Duration = Duration::from_millis(400);

// ───────────────────────────── captured log ─────────────────────────────

struct Capture;

fn lines() -> &'static Mutex<Vec<String>> {
    static LINES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    LINES.get_or_init(|| Mutex::new(Vec::new()))
}

/// Keeps what the daemon's journald logger would write at its most verbose level
/// (`RBKEEPERD_LOG=debug`), through the same filter.
impl log::Log for Capture {
    fn enabled(&self, m: &log::Metadata<'_>) -> bool {
        rb_keeperd::logging::allowed(m, log::LevelFilter::Debug)
    }
    fn log(&self, r: &log::Record<'_>) {
        if !self.enabled(r.metadata()) {
            return;
        }
        lines().lock().unwrap().push(format!("{} {} {}", r.level(), r.target(), r.args()));
    }
    fn flush(&self) {}
}

fn capture_logs() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        log::set_boxed_logger(Box::new(Capture)).unwrap();
        log::set_max_level(log::LevelFilter::Trace);
    });
}

fn log_text() -> String {
    lines().lock().unwrap().join("\n")
}

/// Tests share one logger, so this checks the whole binary's log so far.
fn assert_no_secret_logged(extra: &[&str]) {
    let all = log_text();
    for s in [TOKEN, PASSWORD, USER_VALUE, PASS_VALUE, MEMO_VALUE, OTP_VALUE].iter().chain(extra) {
        let hits: Vec<String> = all.lines().filter(|l| l.contains(s)).map(|l| l.split(' ').take(2).collect::<Vec<_>>().join(" ")).collect();
        assert!(hits.is_empty(), "a fixture secret reached the log via {:?}", hits);
    }
}

// ───────────────────────────── mock server ─────────────────────────────

type Sock = WebSocketStream<TcpStream>;

struct VaultState {
    status: u16,
    body: String,
    hits: usize,
    auth: Vec<String>,
    methods: Vec<String>,
}

struct Mock {
    port: u16,
    headless: mpsc::UnboundedReceiver<(Value, Sock)>,
    keeper: mpsc::UnboundedReceiver<(Option<String>, Sock)>,
    vault: Arc<Mutex<VaultState>>,
    keeper_status: Arc<Mutex<u16>>,
}

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buf = vec![0u8; 8192];
    for _ in 0..500 {
        let n = stream.peek(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        if let Some(i) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf[..i]).into_owned());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    None
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

async fn serve_vault(mut stream: TcpStream, head: String, state: Arc<Mutex<VaultState>>) {
    let mut sink = vec![0u8; head.len() + 4];
    let _ = stream.read_exact(&mut sink).await;
    let (status, body) = {
        let mut s = state.lock().unwrap();
        s.hits += 1;
        s.methods.push(head.split_whitespace().next().unwrap_or("").to_string());
        s.auth.push(header(&head, "authorization").unwrap_or("").to_string());
        (s.status, s.body.clone())
    };
    let resp = format!(
        "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn start_mock(vault_body: String) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (htx, hrx) = mpsc::unbounded_channel();
    let (ktx, krx) = mpsc::unbounded_channel();
    let vault = Arc::new(Mutex::new(VaultState { status: 200, body: vault_body, hits: 0, auth: vec![], methods: vec![] }));
    let keeper_status = Arc::new(Mutex::new(101u16));
    let (v, ks) = (vault.clone(), keeper_status.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            let (htx, ktx, v, ks) = (htx.clone(), ktx.clone(), v.clone(), ks.clone());
            tokio::spawn(async move {
                let Some(head) = read_head(&mut stream).await else { return };
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                if path == "/api/vault" {
                    return serve_vault(stream, head, v).await;
                }
                let auth = header(&head, "authorization").map(str::to_string);
                let refuse = *ks.lock().unwrap();
                #[allow(clippy::result_large_err)] // the signature tungstenite asks for
                let cb = |_: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                    if path == "/api/keeper/ws" && refuse != 101 {
                        let mut e = ErrorResponse::new(None);
                        *e.status_mut() = StatusCode::from_u16(refuse).unwrap();
                        return Err(e);
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await else { return };
                match path.as_str() {
                    "/api/keeper/headless/ws" => {
                        let Some(Ok(Message::Text(t))) = ws.next().await else { return };
                        let _ = htx.send((serde_json::from_str(&t).unwrap(), ws));
                    }
                    "/api/keeper/ws" => {
                        let _ = ktx.send((auth, ws));
                    }
                    _ => {}
                }
            });
        }
    });
    Mock { port, headless: hrx, keeper: krx, vault, keeper_status }
}

// ───────────────────────────── fixtures ─────────────────────────────

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/rbkeeper-unlock-v1-vectors.json")).unwrap()
}

fn identity() -> Identity {
    let hex_seed = vectors()["identity"]["ed25519_seed_hex"].as_str().unwrap().to_string();
    let seed: [u8; 32] = hex::decode(hex_seed).unwrap().try_into().unwrap();
    Identity::from_seed(&seed)
}

fn blob() -> Vec<u8> {
    json!({"fields": {
        "bank|bank.example|#user": {"value": USER_VALUE, "auto": true},
        "bank|bank.example|#pass": {"value": PASS_VALUE, "auto": true},
        "bank|bank.example|#memo": {"value": MEMO_VALUE, "auto": false},
        "bank|bank.example|#otp": {"value": OTP_VALUE, "auto": true},
        "bank|bank.example|#gone": {"value": "x", "auto": true, "deleted": true},
    }, "cards": [{"number": "4111111111111111"}]})
    .to_string()
    .into_bytes()
}

fn vault_body(format: Format, password: &str, version: u64) -> String {
    let (ct, secret_id) = encrypt_for_tests(format, password, &[7u8; 16], &[9u8; 12], &blob());
    json!({"version": version, "secret_id": secret_id, "format": format.as_str(), "ciphertext": ct}).to_string()
}

/// A blob with cards, as raw text: `json!` would sort the keys, and card order matters.
/// visa: `*.shop.example`; amex: `shop.example` and `travel.example`; old: a tombstone
/// that still carries data and `*`; nocvv: `nocvv.example`, no CVV.
fn card_blob(meta: &str) -> Vec<u8> {
    let cards = format!(
        r#"{{
        "visa": {{"holder": "{VISA_HOLDER}", "number": "4000 1234 9876 5432 107", "cvv": "{VISA_CVV}",
                  "exp_month": "4", "exp_year": "2029", "domains": ["*.shop.example"], "updated_at": "2026-11-01T00:00:00Z",
                  "billing": {{"address_line1": "{VISA_STREET}", "address_line2": "", "city": "Town", "zip": "{VISA_ZIP}", "state": "", "country": "US"}}}},
        "amex": {{"holder": "AMEX HOLDER", "number": "3400 000000 00009", "cvv": "{AMEX_CVV}",
                  "exp_month": 12, "exp_year": 30, "domains": ["shop.example", "travel.example"]}},
        "old":  {{"deleted": true, "updated_at": "2026-11-02T00:00:00Z", "holder": "OLD", "number": "{OLD_NUMBER}", "cvv": "999",
                  "exp_month": "1", "exp_year": "2030", "domains": ["*"]}},
        "nocvv": {{"holder": "NO CVV", "number": "{NOCVV_NUMBER}", "exp_month": "1", "exp_year": "2031", "domains": ["nocvv.example"]}}
    }}"#
    );
    let fields = json!({"bank|shop.example|#user": {"value": USER_VALUE, "auto": true}});
    format!(r#"{{"schema": 1, "fields": {}, "cards": {}, "cardsMeta": {}}}"#, fields, cards, meta).into_bytes()
}

fn card_vault_body(meta: &str, version: u64) -> String {
    let (ct, secret_id) = encrypt_for_tests(Format::Sha256V2, PASSWORD, &[7u8; 16], &[9u8; 12], &card_blob(meta));
    json!({"version": version, "secret_id": secret_id, "format": "aesgcm-sha256-v2", "ciphertext": ct}).to_string()
}

const DEFAULT_VISA: &str = r#"{"autofill": true, "default": "visa", "updated_at": "2026-11-01T00:00:00Z"}"#;

/// A card-only checkout on `url`.
fn card_request(rid: &str, url: &str, fields: Value) -> Value {
    json!({"type": "fill_request", "request_id": rid, "session_id": "bank", "url": url,
           "message": "pay", "screenshot": "", "fields": fields})
}

fn checkout_fields() -> Value {
    json!([{"selector": "#name", "field": "card-holder-name", "label": "Name on card"},
           {"selector": "#cc", "field": "card-number", "label": "Card number"},
           {"selector": "#exp", "field": "card-exp", "label": "Expiry", "format": "MM / YYYY"},
           {"selector": "#cvc", "field": "card-cvv", "label": "CVC"},
           {"selector": "#zip", "field": "card-billing-address", "label": "ZIP", "format": "ZIP,COUNTRY"}])
}

/// Unlock against a card vault, then send each `(rid, url, fields)` and return the
/// answers (None = silence). Asserts no card value or other secret reached the log.
async fn card_answers(meta: &str, reqs: Vec<(&str, &str, Value)>) -> Vec<Option<Value>> {
    capture_logs();
    let mut m = start_mock(card_vault_body(meta, 1)).await;
    let d = spawn_daemon(m.port);
    let (_first, _info, _auth, mut ws) = unlocked(&mut m, Format::Sha256V2).await;
    let mut out = Vec::new();
    for (rid, url, fields) in reqs {
        send(&mut ws, card_request(rid, url, fields)).await;
        out.push(recv_json(&mut ws, QUIET).await);
    }
    d.abort();
    assert!(m.vault.lock().unwrap().methods.iter().all(|m| m == "GET"), "read-only on the vault");
    assert_no_secret_logged(&CARD_MARKS);
    out
}

fn payload(format: Format) -> Vec<u8> {
    json!({"v": 1, "device_token": TOKEN, "issued_at": 1_790_000_000,
           "vault": {"format": format.as_str(), "password": PASSWORD}})
    .to_string()
    .into_bytes()
}

fn config(port: u16) -> Config {
    let mut c = Config::new(Url::parse(&format!("http://127.0.0.1:{}/", port)).unwrap(), "testhost".into(), BOOT.into());
    c.deny_backoff = Duration::from_millis(300);
    c.rate_backoff = Duration::from_millis(300);
    c.resolved_retry = Duration::from_millis(20);
    c.retry_min = Duration::from_millis(20);
    c.retry_max = Duration::from_millis(200);
    c.skew_retry_min = Duration::from_millis(300);
    c.skew_retry_max = Duration::from_millis(600);
    c.unlock_wait = Duration::from_secs(5);
    c.vault_poll = Duration::from_secs(60);
    c.dead_after = Duration::from_secs(5);
    c.connect_timeout = Duration::from_secs(2);
    c
}

/// The v1 `unlock_request` that a `v1` offer stands for, as the service rebuilds it for
/// Keepers that only know v1 (v2 §4).
fn v1_offer(frame: &Value) -> Value {
    json!({"type": "unlock_request", "headless_id": frame["headless_id"], "boot_id": frame["boot_id"],
           "eph_pub": frame["v1"]["eph_pub"], "ts": frame["ts"], "nonce": frame["nonce"], "sig": frame["v1"]["sig"]})
}

/// One signed request, v1 or v2 without its offer: exact field set, fresh ts, signature.
fn assert_signed(frame: &Value, id: &Identity) {
    let (version, members, key_len) = match frame["type"].as_str().unwrap() {
        "unlock_request" => (Version::V1, 7, 32),
        "unlock_request_v2" => (Version::V2, 8, 1216),
        other => panic!("unexpected request type {}", other),
    };
    assert_eq!(frame["headless_id"], id.headless_id());
    assert_eq!(frame["boot_id"], BOOT);
    let keys: Vec<&String> = frame.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), members, "{:?}", keys);
    if version == Version::V2 {
        assert_eq!(frame["suite"], SUITE_V2);
    }
    assert_eq!(B64.decode(frame["eph_pub"].as_str().unwrap()).unwrap().len(), key_len);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    assert!((frame["ts"].as_i64().unwrap() - now).abs() <= 120);
    let s = |k: &str| frame[k].as_str().unwrap().to_string();
    let fields = RequestFields {
        version,
        headless_id: s("headless_id"),
        boot_id: s("boot_id"),
        eph_pub: s("eph_pub"),
        ts: frame["ts"].as_i64().unwrap(),
        nonce: s("nonce"),
    };
    let sig: [u8; 64] = B64.decode(s("sig")).unwrap().try_into().unwrap();
    let vk = VerifyingKey::from_bytes(&id.public_raw()).unwrap();
    vk.verify(&fields.signing_bytes().unwrap(), &Signature::from_bytes(&sig)).expect("signature verifies");
}

/// Without the marker a Keeper cannot tell a downgrade from an old daemon (v2 §3, §6).
fn assert_nonce_marker(frame: &Value) {
    let nonce = B64.decode(frame["nonce"].as_str().unwrap()).unwrap();
    assert_eq!(nonce.len(), 16);
    assert_eq!(&nonce[8..], NONCE_MARKER, "every signed request carries the marker: {}", frame["type"]);
}

/// The normal first frame: v2 with a v1 offer, each with its own key and signature.
fn assert_valid_request(frame: &Value, id: &Identity) {
    assert_eq!(frame["type"], "unlock_request_v2");
    let mut v2 = frame.clone();
    let offer = v2.as_object_mut().unwrap().remove("v1").expect("a v1 offer");
    assert_eq!(offer.as_object().unwrap().len(), 2, "{:?}", offer);
    assert_signed(&v2, id);
    assert_signed(&v1_offer(frame), id);
    let v2_key = B64.decode(frame["eph_pub"].as_str().unwrap()).unwrap();
    assert_ne!(v2_key[1184..], B64.decode(offer["eph_pub"].as_str().unwrap()).unwrap()[..], "the offer has its own X25519 key");
}

fn seal_to<K: Kem>(eph_pub_b64: &str, info: &str, aad: &str, pt: &[u8]) -> (String, String) {
    let pk = K::PublicKey::from_bytes(&B64.decode(eph_pub_b64).unwrap()).unwrap();
    let (enc, ct) =
        hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, K>(&OpModeS::Base, &pk, info.as_bytes(), pt, aad.as_bytes()).unwrap();
    (B64.encode(enc.to_bytes()), B64.encode(ct))
}

/// The approval of the request in `frame` (v1 or v2 by its type) for `boot`.
fn sealed_response(frame: &Value, boot: &str, rid: &str, pt: &[u8]) -> Value {
    let (hid, key) = (frame["headless_id"].as_str().unwrap(), frame["eph_pub"].as_str().unwrap());
    if frame["type"] == "unlock_request_v2" {
        let (enc, ct) = seal_to::<XWing>(key, &hpke_info(Version::V2, hid, boot), rid, pt);
        json!({"type": "unlock_response", "v": 2, "request_id": rid, "enc": enc, "ciphertext": ct})
    } else {
        let (enc, ct) = seal_to::<X25519HkdfSha256>(key, &hpke_info(Version::V1, hid, boot), rid, pt);
        json!({"type": "unlock_response", "request_id": rid, "enc": enc, "ciphertext": ct})
    }
}

async fn send(ws: &mut Sock, v: Value) {
    ws.send(Message::Text(v.to_string())).await.unwrap();
}

async fn close(ws: &mut Sock, code: u16, reason: &str) {
    let _ = ws.close(Some(CloseFrame { code: CloseCode::from(code), reason: reason.to_string().into() })).await;
}

async fn next_headless(m: &mut Mock) -> (Value, Sock) {
    next_headless_within(m, WAIT).await
}

/// Every request a test receives passes here, so every one is checked for the marker.
async fn next_headless_within(m: &mut Mock, within: Duration) -> (Value, Sock) {
    let (frame, ws) = timeout(within, m.headless.recv()).await.expect("an unlock request").unwrap();
    assert_nonce_marker(&frame);
    (frame, ws)
}

async fn next_keeper(m: &mut Mock) -> (Option<String>, Sock) {
    timeout(WAIT, m.keeper.recv()).await.expect("a keeper connection").unwrap()
}

/// Approve the request on `ws` like a desktop Keeper that knows its version would.
async fn approve(ws: &mut Sock, frame: &Value, rid: &str, pt: &[u8]) {
    send(ws, json!({"type": "unlock_pending", "request_id": rid})).await;
    send(ws, sealed_response(frame, BOOT, rid, pt)).await;
}

async fn recv_json(ws: &mut Sock, within: Duration) -> Option<Value> {
    loop {
        match timeout(within, ws.next()).await {
            Err(_) => return None,
            Ok(Some(Ok(Message::Text(t)))) => return Some(serde_json::from_str(&t).unwrap()),
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return None,
            Ok(Some(Ok(_))) => continue,
        }
    }
}

/// Unlock through the mock and return the keeper socket after `device_info`.
async fn unlocked(m: &mut Mock, format: Format) -> (Value, Value, Option<String>, Sock) {
    let (first, mut hws) = next_headless(m).await;
    assert_valid_request(&first, &identity());
    approve(&mut hws, &first, "req-1", &payload(format)).await;
    let (auth, mut kws) = next_keeper(m).await;
    let info = recv_json(&mut kws, WAIT).await.expect("device_info");
    (first, info, auth, kws)
}

fn fill_request(rid: &str, fields: Value) -> Value {
    json!({"type": "fill_request", "request_id": rid, "session_id": "bank", "url": "https://www.bank.example/login",
           "message": "log in", "screenshot": "", "fields": fields})
}

fn spawn_daemon(port: u16) -> tokio::task::JoinHandle<Result<(), daemon::Fatal>> {
    spawn_daemon_with(config(port))
}

fn spawn_daemon_with(cfg: Config) -> tokio::task::JoinHandle<Result<(), daemon::Fatal>> {
    tokio::spawn(daemon::run(cfg, identity()))
}

// ───────────────────────────── tests ─────────────────────────────

#[tokio::test]
async fn unlocks_announces_headless_and_serves_only_all_auto_fills() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 4)).await;
    let d = spawn_daemon(m.port);
    let (first, info, auth, mut ws) = unlocked(&mut m, Format::Sha256V2).await;

    assert_eq!(auth.as_deref(), Some(format!("Bearer {}", TOKEN).as_str()), "keeper socket uses the device token");
    assert_eq!(m.vault.lock().unwrap().auth, vec![format!("Bearer {}", TOKEN)], "one vault pull with the token");
    assert_eq!(info["type"], "device_info");
    assert_eq!(info["app"], "rb-keeperd");
    assert_eq!(info["device"]["platform"], "headless");
    assert_eq!(info["device"]["id"], identity().headless_id());
    assert_eq!(info["device"]["name"], "testhost");
    assert_eq!(info["vault"], json!({"schema": 1, "format": "aesgcm-sha256-v2", "has_key": true, "version": 4}));
    assert!(!info.to_string().contains("secret_id"), "device_info never carries secret_id");

    send(&mut ws, json!({"type": "ping"})).await;
    assert_eq!(recv_json(&mut ws, WAIT).await, Some(json!({"type": "pong"})));

    send(&mut ws, fill_request("f1", json!([{"selector": "#user", "field": "username", "label": "User"},
                                             {"selector": "#pass", "field": "password", "label": "Password"}]))).await;
    assert_eq!(
        recv_json(&mut ws, WAIT).await,
        Some(json!({"type": "fill_response", "request_id": "f1",
                    "values": [{"selector": "#user", "value": USER_VALUE}, {"selector": "#pass", "value": PASS_VALUE}]}))
    );

    // Silence for: a non-auto field, a one-time code (even stored auto), a missing or
    // deleted field, another session, and any secret_request.
    let mut other = fill_request("f6", json!([{"selector": "#user"}]));
    other["session_id"] = json!("mail");
    for (i, frame) in [
        fill_request("f2", json!([{"selector": "#user"}, {"selector": "#memo"}])),
        fill_request("f3", json!([{"selector": "#otp", "field": "code"}])),
        fill_request("f4", json!([{"selector": "#nope"}])),
        fill_request("f5", json!([{"selector": "#gone"}])),
        other,
        json!({"type": "secret_request", "request_id": "s1", "session_id": "bank", "secret": "card"}),
    ]
    .into_iter()
    .enumerate()
    {
        send(&mut ws, frame).await;
        assert_eq!(recv_json(&mut ws, QUIET).await, None, "case {} must get no answer", i);
    }
    // Still alive and serving after the silent ones.
    send(&mut ws, json!({"type": "ping"})).await;
    assert_eq!(recv_json(&mut ws, WAIT).await, Some(json!({"type": "pong"})));

    d.abort();
    let log = log_text();
    for key in [&first["eph_pub"], &first["v1"]["eph_pub"]] {
        let code = comparison_code(&B64.decode(key.as_str().unwrap()).unwrap(), BOOT);
        assert!(log.contains(&code), "the comparison code of each offered key is logged");
    }
    assert!(log.contains("approved with V2"));
    assert!(log.contains("served 2 field(s)") && log.contains("left for a person"));
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn pbkdf2_vaults_unlock_too() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Pbkdf2V2, PASSWORD, 2)).await;
    let d = spawn_daemon(m.port);
    let (_first, info, _auth, mut ws) = unlocked(&mut m, Format::Pbkdf2V2).await;
    assert_eq!(info["vault"]["format"], "aesgcm-pbkdf2-v2");
    send(&mut ws, fill_request("p1", json!([{"selector": "#pass"}]))).await;
    let got = recv_json(&mut ws, WAIT).await.unwrap();
    assert_eq!(got["values"][0]["value"], PASS_VALUE);
    d.abort();
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn timeout_and_cancel_retry_with_a_fresh_nonce_and_the_same_key() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    let (first, mut ws) = next_headless(&mut m).await;
    assert_valid_request(&first, &identity());
    send(&mut ws, json!({"type": "unlock_pending", "request_id": "r1"})).await;
    send(&mut ws, json!({"type": "unlock_resolved", "request_id": "r1", "status": "timeout"})).await;

    let (second, mut ws) = next_headless(&mut m).await;
    assert_valid_request(&second, &identity());
    assert_ne!(second["nonce"], first["nonce"], "fresh nonce");
    assert_eq!(second["eph_pub"], first["eph_pub"], "the unspent EK is reused");
    send(&mut ws, json!({"type": "unlock_pending", "request_id": "r2"})).await;
    send(&mut ws, json!({"type": "unlock_resolved", "request_id": "r2", "status": "cancelled"})).await;

    let (third, mut ws) = next_headless(&mut m).await;
    assert_ne!(third["nonce"], second["nonce"]);
    // An answer for some other request is not ours: the daemon drops the attempt.
    send(&mut ws, json!({"type": "unlock_pending", "request_id": "r3"})).await;
    send(&mut ws, json!({"type": "unlock_response", "request_id": "r-other", "denied": true})).await;
    let (fourth, mut ws) = next_headless(&mut m).await;
    assert_ne!(fourth["nonce"], third["nonce"]);
    approve(&mut ws, &fourth, "r4", &payload(Format::Sha256V2)).await;
    next_keeper(&mut m).await;
    d.abort();
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn deny_backs_off_before_asking_again() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    let (_first, mut ws) = next_headless(&mut m).await;
    send(&mut ws, json!({"type": "unlock_pending", "request_id": "r1"})).await;
    let t0 = tokio::time::Instant::now();
    send(&mut ws, json!({"type": "unlock_response", "request_id": "r1", "denied": true})).await;
    let (_second, _ws) = next_headless(&mut m).await;
    assert!(t0.elapsed() >= Duration::from_millis(300), "waited deny_backoff, not {:?}", t0.elapsed());
    d.abort();
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn close_1013_waits_the_rate_window() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    let (_first, mut ws) = next_headless(&mut m).await;
    let t0 = tokio::time::Instant::now();
    close(&mut ws, 1013, "rate limited").await;
    let (_second, _ws) = next_headless(&mut m).await;
    assert!(t0.elapsed() >= Duration::from_millis(300), "waited rate_backoff, not {:?}", t0.elapsed());
    d.abort();
}

#[tokio::test]
async fn close_1008_on_unlock_is_fatal() {
    capture_logs();
    // The server's identity refusal and a reason it may add later both stop the daemon (main maps the Fatal to exit 78).
    for reason in ["unlock_request rejected", "something new"] {
        let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
        let d = spawn_daemon(m.port);
        let (_first, mut ws) = next_headless(&mut m).await;
        close(&mut ws, 1008, reason).await;
        let res = timeout(WAIT, d).await.expect("run returns").unwrap();
        let err = res.expect_err("1008 stops the daemon");
        assert!(err.0.contains("1008") && err.0.contains(reason), "{}", err.0);
        assert!(timeout(QUIET, m.headless.recv()).await.is_err(), "no further request after 1008 {}", reason);
    }
}

#[tokio::test]
async fn close_1008_stale_timestamp_backs_off_and_asks_again() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let mut cfg = config(m.port);
    // Over a second, so the retry's `ts` must differ if it is really re-stamped.
    cfg.skew_retry_min = Duration::from_millis(1100);
    cfg.skew_retry_max = Duration::from_millis(2200);
    let d = spawn_daemon_with(cfg);

    let (first, mut ws) = next_headless(&mut m).await;
    assert_valid_request(&first, &identity());
    let t0 = tokio::time::Instant::now();
    close(&mut ws, 1008, "stale timestamp").await;
    let (second, mut ws) = next_headless(&mut m).await;
    assert!(t0.elapsed() >= Duration::from_millis(1100), "waited skew_retry_min, not {:?}", t0.elapsed());
    assert!(!d.is_finished(), "a stale timestamp never stops the daemon");
    assert_valid_request(&second, &identity());
    assert_ne!(second["nonce"], first["nonce"], "fresh nonce");
    assert!(second["ts"].as_i64() > first["ts"].as_i64(), "fresh ts: {} then {}", first["ts"], second["ts"]);
    assert_eq!(second["eph_pub"], first["eph_pub"], "the unspent EK is reused");

    // Still off: the wait doubles.
    let t1 = tokio::time::Instant::now();
    close(&mut ws, 1008, "stale timestamp").await;
    let (third, mut ws) = next_headless(&mut m).await;
    assert!(t1.elapsed() >= Duration::from_millis(2200), "backoff doubled, not {:?}", t1.elapsed());
    assert_ne!(third["nonce"], second["nonce"]);
    assert_eq!(third["eph_pub"], first["eph_pub"]);

    // The clock is fixed: the mock accepts and a Keeper approves.
    approve(&mut ws, &third, "r3", &payload(Format::Sha256V2)).await;
    let (_auth, mut kws) = next_keeper(&mut m).await;
    assert_eq!(recv_json(&mut kws, WAIT).await.unwrap()["type"], "device_info");
    assert!(!d.is_finished());
    d.abort();
    assert!(log_text().contains("clock is off — check NTP"), "the WARN names the clock");
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn close_1008_replayed_nonce_asks_again_at_once() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let mut cfg = config(m.port);
    cfg.skew_retry_min = Duration::from_secs(30);
    cfg.retry_min = Duration::from_secs(30);
    let d = spawn_daemon_with(cfg);

    let (first, mut ws) = next_headless(&mut m).await;
    close(&mut ws, 1008, "replayed nonce").await;
    // Any backoff here would be 30 s; the retry comes well before that.
    let (second, mut ws) = next_headless_within(&mut m, Duration::from_secs(10)).await;
    assert!(!d.is_finished(), "a replayed nonce never stops the daemon");
    assert_valid_request(&second, &identity());
    assert_ne!(second["nonce"], first["nonce"], "fresh nonce");
    assert!(second["ts"].as_i64() >= first["ts"].as_i64());
    assert_eq!(second["eph_pub"], first["eph_pub"], "the unspent EK is reused");
    approve(&mut ws, &second, "r2", &payload(Format::Sha256V2)).await;
    next_keeper(&mut m).await;
    d.abort();
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn repeated_replayed_nonces_back_off() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let mut cfg = config(m.port);
    cfg.retry_min = Duration::from_millis(300);
    let d = spawn_daemon_with(cfg);
    let (_first, mut ws) = next_headless(&mut m).await;
    close(&mut ws, 1008, "replayed nonce").await;
    let (_second, mut ws) = next_headless(&mut m).await;
    let t0 = tokio::time::Instant::now();
    close(&mut ws, 1008, "replayed nonce").await;
    let (_third, _ws) = next_headless(&mut m).await;
    assert!(t0.elapsed() >= Duration::from_millis(300), "a second replay in a row waits retry_min, not {:?}", t0.elapsed());
    assert!(!d.is_finished());
    d.abort();
}

#[tokio::test]
async fn a_response_that_does_not_open_spends_the_key() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    let (first, mut ws) = next_headless(&mut m).await;
    // Sealed with the wrong info (another boot): open fails, and the EK is gone.
    send(&mut ws, json!({"type": "unlock_pending", "request_id": "r1"})).await;
    send(&mut ws, sealed_response(&first, "other-boot", "r1", &payload(Format::Sha256V2))).await;
    let (second, _ws) = next_headless(&mut m).await;
    assert_ne!(second["eph_pub"], first["eph_pub"], "a spent EK is never reused");
    assert_ne!(second["v1"]["eph_pub"], first["v1"]["eph_pub"], "the v1 key is spent with it");
    d.abort();
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn an_older_keeper_unlocks_through_the_v1_offer() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    let (first, mut ws) = next_headless(&mut m).await;
    assert_valid_request(&first, &identity());
    // The service shows an older Keeper only the v1 request; its answer has no `v`.
    let offer = v1_offer(&first);
    assert_nonce_marker(&offer);
    approve(&mut ws, &offer, "r1", &payload(Format::Sha256V2)).await;
    let (_auth, mut kws) = next_keeper(&mut m).await;
    assert_eq!(recv_json(&mut kws, WAIT).await.unwrap()["type"], "device_info");
    d.abort();
    assert!(log_text().contains("approved with V1"));
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn a_v1_answer_without_a_v1_offer_is_refused() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let mut cfg = config(m.port);
    cfg.allow_v1 = false;
    let d = spawn_daemon_with(cfg);
    let (first, mut ws) = next_headless(&mut m).await;
    assert_signed(&first, &identity());
    assert_eq!(first["type"], "unlock_request_v2");
    // Nobody can seal to a v1 key that was never sent; any v1 answer must be turned away
    // for its version, not because it happens not to open.
    let mut v1 = first.clone();
    v1["type"] = json!("unlock_request");
    v1["eph_pub"] = vectors()["hpke"]["recipient_pk"].clone();
    approve(&mut ws, &v1, "r1", &payload(Format::Sha256V2)).await;
    let (second, mut ws) = next_headless(&mut m).await;
    assert!(log_text().contains("V1 answer to a request that did not offer it"));
    assert_ne!(second["eph_pub"], first["eph_pub"], "the refused answer spent the keys");
    assert!(m.keeper.try_recv().is_err(), "not unlocked");

    // With v1 off there is no fallback either.
    close(&mut ws, 1008, "malformed unlock_request").await;
    let err = timeout(WAIT, d).await.expect("run returns").unwrap().expect_err("1008 stops the daemon");
    assert!(err.0.contains("malformed unlock_request"), "{}", err.0);
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn a_service_without_v2_gets_a_marked_v1_request() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let mut cfg = config(m.port);
    cfg.retry_min = Duration::from_secs(30); // the fallback must not wait for a backoff
    let d = spawn_daemon_with(cfg);
    let (first, mut ws) = next_headless(&mut m).await;
    assert_valid_request(&first, &identity());
    close(&mut ws, 1008, "malformed unlock_request").await;

    let (plain, mut ws) = next_headless_within(&mut m, Duration::from_secs(10)).await;
    assert_eq!(plain["type"], "unlock_request", "plain v1 after the refusal");
    assert_signed(&plain, &identity());
    assert_ne!(plain["nonce"], first["nonce"], "fresh nonce");
    assert_eq!(plain["eph_pub"], first["v1"]["eph_pub"], "the unspent v1 key, so its logged code still holds");
    // The request expires unanswered: the next round tries v2 first again.
    send(&mut ws, json!({"type": "unlock_pending", "request_id": "r1"})).await;
    send(&mut ws, json!({"type": "unlock_resolved", "request_id": "r1", "status": "timeout"})).await;
    let (again, mut ws) = next_headless(&mut m).await;
    assert_valid_request(&again, &identity());
    close(&mut ws, 1008, "malformed unlock_request").await;

    let (plain, mut ws) = next_headless(&mut m).await;
    assert_eq!(plain["type"], "unlock_request");
    approve(&mut ws, &plain, "r2", &payload(Format::Sha256V2)).await;
    let (_auth, mut kws) = next_keeper(&mut m).await;
    assert_eq!(recv_json(&mut kws, WAIT).await.unwrap()["type"], "device_info");
    d.abort();
    assert!(log_text().contains("does not accept the post-quantum unlock"), "the fallback is a WARN");
    assert_no_secret_logged(&[]);
}

/// One round against a service from before v2: it refuses the v2 request as malformed and
/// closes the v1 request that follows with 1008 `reason`. Returns when that close was sent.
async fn refuse_round_without_v2(m: &mut Mock, (v2, mut ws): (Value, Sock), reason: &str) -> tokio::time::Instant {
    assert_eq!(v2["type"], "unlock_request_v2", "every round starts with v2");
    close(&mut ws, 1008, "malformed unlock_request").await;
    let (plain, mut ws) = next_headless(m).await;
    assert_eq!(plain["type"], "unlock_request", "plain v1 after the refusal");
    let t = tokio::time::Instant::now();
    close(&mut ws, 1008, reason).await;
    t
}

#[tokio::test]
async fn repeated_replayed_nonces_back_off_without_v2_too() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let mut cfg = config(m.port);
    cfg.retry_min = Duration::from_millis(600);
    cfg.retry_max = Duration::from_millis(1200);
    let d = spawn_daemon_with(cfg);
    let first = next_headless(&mut m).await;
    refuse_round_without_v2(&mut m, first, "replayed nonce").await;
    let second = next_headless(&mut m).await;
    let t = refuse_round_without_v2(&mut m, second, "replayed nonce").await;
    let _third = next_headless(&mut m).await;
    assert!(t.elapsed() >= Duration::from_millis(600), "the second replay waits retry_min, not {:?}", t.elapsed());
    assert!(!d.is_finished());
    d.abort();
}

#[tokio::test]
async fn stale_clock_waits_grow_without_v2_too() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let mut cfg = config(m.port);
    cfg.skew_retry_min = Duration::from_millis(600);
    cfg.skew_retry_max = Duration::from_millis(1200);
    let d = spawn_daemon_with(cfg);
    let mut round = next_headless(&mut m).await;
    for wait in [600, 1200].map(Duration::from_millis) {
        let t = refuse_round_without_v2(&mut m, round, "stale timestamp").await;
        round = next_headless(&mut m).await;
        assert!(t.elapsed() >= wait, "waited {:?}, not {:?}", t.elapsed(), wait);
    }
    assert!(!d.is_finished());
    d.abort();
}

#[tokio::test]
async fn a_malformed_refusal_of_the_v1_fallback_is_fatal() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    for _ in 0..2 {
        let (_frame, mut ws) = next_headless(&mut m).await;
        close(&mut ws, 1008, "malformed unlock_request").await;
    }
    let err = timeout(WAIT, d).await.expect("run returns").unwrap().expect_err("never a loop of refusals");
    assert!(err.0.contains("malformed unlock_request"), "{}", err.0);
    assert!(timeout(QUIET, m.headless.recv()).await.is_err());
}

async fn assert_relocks(m: &mut Mock, first: &Value) {
    let (again, mut ws) = next_headless(m).await;
    assert_valid_request(&again, &identity());
    assert_ne!(again["eph_pub"], first["eph_pub"], "re-unlock uses a new EK");
    // Unlock again and make sure the daemon is fully back.
    m.vault.lock().unwrap().status = 200;
    *m.keeper_status.lock().unwrap() = 101;
    approve(&mut ws, &again, "req-2", &payload(Format::Sha256V2)).await;
    let (_auth, mut kws) = next_keeper(m).await;
    assert_eq!(recv_json(&mut kws, WAIT).await.unwrap()["type"], "device_info");
}

#[tokio::test]
async fn a_vault_from_another_password_locks_and_asks_again() {
    capture_logs();
    // The server's vault was re-keyed (secret_id no longer matches our password).
    let mut m = start_mock(vault_body(Format::Sha256V2, "fixture-other-password-Qq5", 1)).await;
    let d = spawn_daemon(m.port);
    let (first, mut hws) = next_headless(&mut m).await;
    approve(&mut hws, &first, "req-1", &payload(Format::Sha256V2)).await;
    // Fix the vault only once the mismatched one was pulled, or a slow daemon reads the good one.
    timeout(WAIT, async {
        while m.vault.lock().unwrap().hits == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a vault pull");
    assert!(timeout(QUIET, m.keeper.recv()).await.is_err(), "no keeper socket with a mismatched key");
    m.vault.lock().unwrap().body = vault_body(Format::Sha256V2, PASSWORD, 2);
    assert_relocks(&mut m, &first).await;
    d.abort();
    assert!(log_text().contains("locked:"));
    assert_no_secret_logged(&["fixture-other-password-Qq5"]);
}

#[tokio::test]
async fn keeper_close_1008_locks_and_asks_again() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    let (first, _info, _auth, mut ws) = unlocked(&mut m, Format::Sha256V2).await;
    close(&mut ws, 1008, "revoked").await;
    assert_relocks(&mut m, &first).await;
    d.abort();
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn a_refused_token_locks_and_asks_again() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    let (first, _info, _auth, mut ws) = unlocked(&mut m, Format::Sha256V2).await;
    // The token stops working: the vault answers 401 on the next pull.
    m.vault.lock().unwrap().status = 401;
    send(&mut ws, json!({"type": "vault_updated", "version": 9})).await;
    assert_relocks(&mut m, &first).await;
    d.abort();
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn a_401_keeper_handshake_locks() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    *m.keeper_status.lock().unwrap() = 401;
    let d = spawn_daemon(m.port);
    let (first, mut hws) = next_headless(&mut m).await;
    approve(&mut hws, &first, "req-1", &payload(Format::Sha256V2)).await;
    assert_relocks(&mut m, &first).await;
    d.abort();
    assert_no_secret_logged(&[]);
}

#[tokio::test]
async fn transient_failures_do_not_lock() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let d = spawn_daemon(m.port);
    let (_first, _info, _auth, mut ws) = unlocked(&mut m, Format::Sha256V2).await;
    // A 500 on a pull keeps the held vault; a plain close reconnects with the same token.
    m.vault.lock().unwrap().status = 500;
    send(&mut ws, json!({"type": "vault_updated", "version": 2})).await;
    send(&mut ws, json!({"type": "ping"})).await;
    assert_eq!(recv_json(&mut ws, WAIT).await, Some(json!({"type": "pong"})));
    close(&mut ws, 1001, "going away").await;
    let (auth, mut ws) = next_keeper(&mut m).await;
    assert_eq!(auth.as_deref(), Some(format!("Bearer {}", TOKEN).as_str()));
    assert_eq!(recv_json(&mut ws, WAIT).await.unwrap()["vault"]["version"], 1, "still the held vault");
    // A vault_updated that is not newer does not pull.
    let hits = m.vault.lock().unwrap().hits;
    send(&mut ws, json!({"type": "vault_updated", "version": 1})).await;
    send(&mut ws, json!({"type": "ping"})).await;
    recv_json(&mut ws, WAIT).await;
    assert_eq!(m.vault.lock().unwrap().hits, hits);
    assert!(timeout(QUIET, m.headless.recv()).await.is_err(), "never went back to unlock");
    d.abort();
    assert_no_secret_logged(&[]);
}

// ───────────────────────────── cards ─────────────────────────────

#[tokio::test]
async fn card_only_requests_are_answered_from_the_default_card() {
    // amex is approved for shop.example too; the default wins.
    let got = card_answers(DEFAULT_VISA, vec![("c1", "https://www.Shop.example/checkout", checkout_fields())]).await;
    assert_eq!(
        got[0],
        Some(json!({"type": "fill_response", "request_id": "c1", "values": [
            {"selector": "#name", "value": VISA_HOLDER},
            {"selector": "#cc", "value": VISA_NUMBER},
            {"selector": "#exp", "value": "04 / 2029"},
            {"selector": "#cvc", "value": VISA_CVV},
            {"selector": "#zip", "value": format!("{}, US", VISA_ZIP)}]}))
    );
    assert!(log_text().contains("served 5 card field(s)"));
}

#[tokio::test]
async fn a_card_not_approved_for_the_host_falls_back_to_the_next_approved_one() {
    let fields = json!([{"selector": "#cc", "field": "card-number"}, {"selector": "#exp", "field": "card-exp"},
                        {"selector": "#cvc", "field": "card-cvv"}]);
    let got = card_answers(DEFAULT_VISA, vec![
        ("c1", "https://travel.example/pay", fields.clone()),
        ("c2", "https://nowhere.example/pay", fields),
    ])
    .await;
    assert_eq!(got[0], Some(json!({"type": "fill_response", "request_id": "c1", "values": [
        {"selector": "#cc", "value": AMEX_NUMBER}, {"selector": "#exp", "value": "12/30"},
        {"selector": "#cvc", "value": AMEX_CVV}]})), "visa (default) is not approved for travel.example");
    assert_eq!(got[1], None, "no card approved for the host: never guessed");
}

#[tokio::test]
async fn a_tombstoned_card_is_ignored() {
    // "old" is deleted but still says "*" and holds data; as the default it must not count.
    let meta = r#"{"autofill": true, "default": "old"}"#;
    let cc = json!([{"selector": "#cc", "field": "card-number"}]);
    let got = card_answers(meta, vec![
        ("c1", "https://elsewhere.example/pay", cc.clone()),
        ("c2", "https://shop.example/pay", cc),
    ])
    .await;
    assert_eq!(got[0], None, "only the tombstone matched");
    assert_eq!(got[1].as_ref().unwrap()["values"][0]["value"], VISA_NUMBER, "a tombstoned default: plain order");
}

#[tokio::test]
async fn autofill_off_fills_no_card() {
    let meta = r#"{"autofill": false, "default": "visa"}"#;
    let got = card_answers(meta, vec![
        ("c1", "https://shop.example/pay", checkout_fields()),
        // Fields are unaffected by the card switch.
        ("f1", "https://shop.example/login", json!([{"selector": "#user", "field": "username"}])),
    ])
    .await;
    assert_eq!(got[0], None);
    assert_eq!(got[1].as_ref().unwrap()["values"][0]["value"], USER_VALUE);
}

#[tokio::test]
async fn a_missing_cvv_means_no_fill() {
    let got = card_answers(DEFAULT_VISA, vec![
        ("c1", "https://nocvv.example/pay", json!([{"selector": "#cc", "field": "card-number"}, {"selector": "#cvc", "field": "card-cvv"}])),
        ("c2", "https://nocvv.example/pay", json!([{"selector": "#cc", "field": "card-number"}, {"selector": "#exp", "field": "card-exp", "format": "MMYY"}])),
        // A request mixing a card field with any other kind is not a card request.
        ("c3", "https://shop.example/pay", json!([{"selector": "#cc", "field": "card-number"}, {"selector": "#user", "field": "username"}])),
    ])
    .await;
    assert_eq!(got[0], None, "nobody is here to type the CVV; never an empty one");
    assert_eq!(got[1], Some(json!({"type": "fill_response", "request_id": "c2", "values": [
        {"selector": "#cc", "value": NOCVV_NUMBER}, {"selector": "#exp", "value": "0131"}]})), "the CVV was not asked for");
    assert_eq!(got[2], None);
}

#[tokio::test]
async fn a_changed_default_applies_after_the_next_pull() {
    capture_logs();
    let mut m = start_mock(card_vault_body(DEFAULT_VISA, 1)).await;
    let d = spawn_daemon(m.port);
    let (_first, _info, _auth, mut ws) = unlocked(&mut m, Format::Sha256V2).await;
    let cc = json!([{"selector": "#cc", "field": "card-number"}]);
    send(&mut ws, card_request("c1", "https://shop.example/pay", cc.clone())).await;
    assert_eq!(recv_json(&mut ws, WAIT).await.unwrap()["values"][0]["value"], VISA_NUMBER);

    // Another Keeper makes amex the default and pushes version 2.
    m.vault.lock().unwrap().body = card_vault_body(r#"{"autofill": true, "default": "amex", "updated_at": "2026-11-03T00:00:00Z"}"#, 2);
    send(&mut ws, json!({"type": "vault_updated", "version": 2})).await;
    send(&mut ws, card_request("c2", "https://shop.example/pay", cc)).await;
    assert_eq!(recv_json(&mut ws, WAIT).await.unwrap()["values"][0]["value"], AMEX_NUMBER);
    d.abort();
    let v = m.vault.lock().unwrap();
    assert_eq!(v.hits, 2, "one pull at unlock, one on vault_updated; no restart");
    assert!(v.methods.iter().all(|m| m == "GET"), "never a PUT");
    drop(v);
    assert_no_secret_logged(&CARD_MARKS);
}

// ───────────────────────────── TLS key exchange ─────────────────────────────

const HEADLESS: &str = "/api/keeper/headless/ws";
const KEEPER: &str = "/api/keeper/ws";
const VAULT: &str = "/api/vault";

/// One TLS connection the daemon made: what its ClientHello offered (in order) and
/// what the handshake settled on.
struct Handshake {
    path: String,
    offered: Vec<NamedGroup>,
    group: NamedGroup,
    version: ProtocolVersion,
    /// `FullWithHelloRetryRequest` when the ClientHello had no key share for `group`.
    kind: HandshakeKind,
}

/// A TLS server with a throwaway certificate in front of the mock: it decrypts, notes
/// the handshake and forwards the bytes.
struct TlsFront {
    port: u16,
    roots: RootCertStore,
    server: Arc<Mutex<Arc<ServerConfig>>>,
    certificate: rcgen::CertifiedKey<rcgen::KeyPair>,
    seen: Arc<Mutex<Vec<Handshake>>>,
}

impl TlsFront {
    async fn start(mock_port: u16, groups: &[&'static dyn SupportedKxGroup], versions: &[&'static SupportedProtocolVersion]) -> TlsFront {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let server = Arc::new(Mutex::new(server_config(&certificate, groups, versions)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (current, log) = (server.clone(), seen.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let (server, log) = (current.lock().unwrap().clone(), log.clone());
                tokio::spawn(async move {
                    let hello = LazyConfigAcceptor::new(Default::default(), stream).await.expect("a ClientHello");
                    let offered = hello.client_hello().named_groups().unwrap_or_default().to_vec();
                    let mut stream = hello.into_stream(server).await.expect("the TLS handshake");
                    let mut head = vec![0u8; 8192];
                    let n = stream.read(&mut head).await.unwrap();
                    let path = String::from_utf8_lossy(&head[..n]).split_whitespace().nth(1).unwrap_or("").to_string();
                    let conn = stream.get_ref().1;
                    log.lock().unwrap().push(Handshake {
                        path,
                        offered,
                        group: conn.negotiated_key_exchange_group().expect("a fresh key exchange").name(),
                        version: conn.protocol_version().unwrap(),
                        kind: conn.handshake_kind().unwrap(),
                    });
                    let mut mock = TcpStream::connect(("127.0.0.1", mock_port)).await.unwrap();
                    mock.write_all(&head[..n]).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut mock).await;
                });
            }
        });
        TlsFront { port, roots, server, certificate, seen }
    }

    /// From now on, handshake like a server with these groups.
    fn switch_to(&self, groups: &[&'static dyn SupportedKxGroup]) {
        *self.server.lock().unwrap() = server_config(&self.certificate, groups, rustls::ALL_VERSIONS);
    }

    /// The daemon's own config, trusting this server's certificate instead of the
    /// public roots.
    fn daemon_config(&self) -> Config {
        let mut c = config(self.port);
        c.server = Url::parse(&format!("https://localhost:{}/", self.port)).unwrap();
        c.tls = tls::client_config(self.roots.clone());
        c
    }

    /// Checks that all three kinds of connection were made, each offering the hybrid
    /// group first, and that every one settled on `group` and `version`. Each must have
    /// sent a key share for `group` right away, except for P-256, which it never does.
    fn assert_all(&self, group: NamedGroup, version: ProtocolVersion) {
        let kind = if group == NamedGroup::secp256r1 { HandshakeKind::FullWithHelloRetryRequest } else { HandshakeKind::Full };
        let seen = self.seen.lock().unwrap();
        for path in [HEADLESS, KEEPER, VAULT] {
            let mine: Vec<&Handshake> = seen.iter().filter(|h| h.path == path).collect();
            assert!(!mine.is_empty(), "no TLS connection for {}", path);
            for h in mine {
                assert_eq!(h.offered.first(), Some(&NamedGroup::X25519MLKEM768), "{} offered {:?}", path, h.offered);
                assert!(h.offered.contains(&NamedGroup::X25519), "{} offers no classical fallback: {:?}", path, h.offered);
                assert_eq!((h.group, h.version, h.kind), (group, version, kind), "{}", path);
            }
        }
    }
}

fn server_config(
    certificate: &rcgen::CertifiedKey<rcgen::KeyPair>,
    groups: &[&'static dyn SupportedKxGroup],
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    let provider = CryptoProvider { kx_groups: groups.to_vec(), ..aws_lc_rs::default_provider() };
    let key = PrivateKeyDer::try_from(certificate.signing_key.serialize_der()).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key)
        .unwrap();
    Arc::new(config)
}

/// Unlock, pull the vault and answer a fill, all over TLS.
async fn unlock_and_fill_over_tls(groups: &[&'static dyn SupportedKxGroup], versions: &[&'static SupportedProtocolVersion]) -> TlsFront {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let front = TlsFront::start(m.port, groups, versions).await;
    let d = spawn_daemon_with(front.daemon_config());
    let (_first, _info, _auth, mut ws) = unlocked(&mut m, Format::Sha256V2).await;
    send(&mut ws, fill_request("r-tls", json!([{"selector": "#user"}]))).await;
    let answer = recv_json(&mut ws, WAIT).await.expect("a fill over TLS");
    assert_eq!(answer["values"], json!([{"selector": "#user", "value": USER_VALUE}]));
    d.abort();
    assert_no_secret_logged(&[]);
    front
}

#[tokio::test]
async fn https_and_websocket_negotiate_the_hybrid_group() {
    let front = unlock_and_fill_over_tls(&[kx_group::X25519MLKEM768, kx_group::X25519], rustls::ALL_VERSIONS).await;
    front.assert_all(NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3);
}

#[tokio::test]
async fn classical_only_servers_still_work() {
    let front = unlock_and_fill_over_tls(&[kx_group::X25519], rustls::ALL_VERSIONS).await;
    front.assert_all(NamedGroup::X25519, ProtocolVersion::TLSv1_3);
    let front = unlock_and_fill_over_tls(&[kx_group::SECP256R1], rustls::ALL_VERSIONS).await;
    front.assert_all(NamedGroup::secp256r1, ProtocolVersion::TLSv1_3);
    let front = unlock_and_fill_over_tls(&[kx_group::X25519], &[&rustls::version::TLS12]).await;
    front.assert_all(NamedGroup::X25519, ProtocolVersion::TLSv1_2);
}

/// One classical handshake must not keep later ones classical: rustls's session store
/// would remember the group and send a key share for that one only.
#[tokio::test]
async fn a_classical_answer_does_not_stick() {
    capture_logs();
    let mut m = start_mock(vault_body(Format::Sha256V2, PASSWORD, 1)).await;
    let front = TlsFront::start(m.port, &[kx_group::X25519], rustls::ALL_VERSIONS).await;
    let d = spawn_daemon_with(front.daemon_config());
    let (_first, _info, _auth, mut ws) = unlocked(&mut m, Format::Sha256V2).await;
    front.assert_all(NamedGroup::X25519, ProtocolVersion::TLSv1_3);

    front.seen.lock().unwrap().clear();
    front.switch_to(&[kx_group::X25519, kx_group::X25519MLKEM768]);
    // Locks the daemon, so it opens all of its connections again.
    close(&mut ws, 1008, "revoked").await;
    let _again = unlocked(&mut m, Format::Sha256V2).await;
    d.abort();
    front.assert_all(NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3);
}

/// The TLS tests swap the trusted roots; this is the config `run` really uses.
#[test]
fn the_production_config_prefers_the_hybrid_group() {
    let c = Config::new(Url::parse("https://rb.example/").unwrap(), "h".into(), "b".into());
    let groups: Vec<NamedGroup> = c.tls.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(groups, [NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1]);
}

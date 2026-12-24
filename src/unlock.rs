//! The unlock exchange: the signed request, the comparison codes, and opening the
//! HPKE-sealed answer with an ephemeral key.
//!
//! Two versions share it. rbkeeper-unlock-v1 (§3–§5; plain § below) seals the answer to
//! an X25519 key. rbkeeper-unlock-v2 (§ marked v2) seals it to an X-Wing key (ML-KEM-768
//! + X25519), so an answer recorded today stays closed if X25519 is broken later.

use std::fmt;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::{Deserializable, Kem, OpModeR, Serializable};
use rand::rngs::OsRng;
use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::identity::Identity;
use crate::vault::Format;

/// The only suite of v2 (v2 §2).
pub const SUITE_V2: &str = "xwing-hkdf-sha256-chacha20poly1305";

/// The last 8 bytes of every nonce this daemon signs, in v1 requests too (v2 §3). A v2
/// Keeper that gets a v1 request with this marker knows that v2 was stripped on the way
/// and refuses it. Without the marker a downgrade to v1 would be silent.
pub const NONCE_MARKER: &[u8; 8] = b"RBKPQ-v2";

/// Protocol version of a request or an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V1,
    V2,
}

impl Version {
    fn request_type(self) -> &'static str {
        match self {
            Version::V1 => "unlock_request",
            Version::V2 => "unlock_request_v2",
        }
    }

    fn info_prefix(self) -> &'static str {
        match self {
            Version::V1 => "rbkeeper-unlock-v1|",
            Version::V2 => "rbkeeper-unlock-v2|",
        }
    }
}

/// What one request lets a Keeper answer with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// `unlock_request_v2` with the `v1` member for older Keepers.
    V2AndV1,
    /// `unlock_request_v2` alone.
    V2,
    /// A plain v1 `unlock_request`, for a service that does not know v2.
    V1,
}

impl Offer {
    fn includes(self, v: Version) -> bool {
        match v {
            Version::V1 => self != Offer::V2,
            Version::V2 => self != Offer::V1,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum UnlockError {
    /// A signed field is not printable ASCII (§2 keeps signing bytes ASCII-only).
    BadField(&'static str),
    /// The answer is not a well-formed `unlock_response`.
    Malformed(&'static str),
    /// The answer names a different request than our `unlock_pending`.
    WrongRequest,
    /// The answer uses a protocol version our request did not offer.
    NotOffered(Version),
    /// The ephemeral key was already used (or wiped).
    KeyGone,
    /// HPKE open failed: wrong key, info or aad, or a tampered ciphertext.
    OpenFailed,
    /// The plaintext opened but is not a v1 payload we can use.
    BadPayload(&'static str),
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnlockError::BadField(n) => write!(f, "field {} is not printable ASCII", n),
            UnlockError::Malformed(why) => write!(f, "malformed unlock_response: {}", why),
            UnlockError::WrongRequest => write!(f, "unlock_response for another request_id"),
            UnlockError::NotOffered(v) => write!(f, "{:?} answer to a request that did not offer it", v),
            UnlockError::KeyGone => write!(f, "ephemeral key already used"),
            UnlockError::OpenFailed => write!(f, "HPKE open failed"),
            UnlockError::BadPayload(why) => write!(f, "unusable unlock payload: {}", why),
        }
    }
}

impl std::error::Error for UnlockError {}

fn printable_ascii(name: &'static str, s: &str) -> Result<(), UnlockError> {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        Ok(())
    } else {
        Err(UnlockError::BadField(name))
    }
}

/// The signed fields of one request (everything but `sig` and the `v1` offer). `version`
/// decides `type`, and v2 also signs `suite`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFields {
    pub version: Version,
    pub headless_id: String,
    pub boot_id: String,
    pub eph_pub: String,
    pub ts: i64,
    pub nonce: String,
}

impl RequestFields {
    fn object(&self) -> Result<Map<String, Value>, UnlockError> {
        printable_ascii("headless_id", &self.headless_id)?;
        printable_ascii("boot_id", &self.boot_id)?;
        printable_ascii("eph_pub", &self.eph_pub)?;
        printable_ascii("nonce", &self.nonce)?;
        // serde_json's Map is a BTreeMap here (no `preserve_order`), so keys serialise
        // sorted; with ASCII-only strings and an integer ts the compact output is the
        // JCS form of §2.
        let mut m = Map::new();
        m.insert("type".into(), Value::from(self.version.request_type()));
        if self.version == Version::V2 {
            m.insert("suite".into(), Value::from(SUITE_V2));
        }
        m.insert("headless_id".into(), Value::from(self.headless_id.clone()));
        m.insert("boot_id".into(), Value::from(self.boot_id.clone()));
        m.insert("eph_pub".into(), Value::from(self.eph_pub.clone()));
        m.insert("ts".into(), Value::from(self.ts));
        m.insert("nonce".into(), Value::from(self.nonce.clone()));
        Ok(m)
    }

    /// The exact bytes the identity key signs (§3).
    pub fn signing_bytes(&self) -> Result<Vec<u8>, UnlockError> {
        Ok(serde_json::to_vec(&Value::Object(self.object()?)).expect("map serialises"))
    }

    fn signature(&self, identity: &Identity) -> Result<String, UnlockError> {
        Ok(B64.encode(identity.sign(&self.signing_bytes()?)))
    }

    /// The first message on the headless socket. `v1_eph_pub` adds the `v1` offer to a v2
    /// request: the v1 request with the same id, boot, ts and nonce, its own key and its
    /// own signature (v2 §3).
    pub fn signed_frame(&self, identity: &Identity, v1_eph_pub: Option<&str>) -> Result<String, UnlockError> {
        let mut m = self.object()?;
        m.insert("sig".into(), Value::from(self.signature(identity)?));
        if let Some(eph_pub) = v1_eph_pub {
            let v1 = RequestFields { version: Version::V1, eph_pub: eph_pub.to_string(), ..self.clone() };
            m.insert("v1".into(), json!({"eph_pub": v1.eph_pub, "sig": v1.signature(identity)?}));
        }
        Ok(serde_json::to_string(&Value::Object(m)).expect("map serialises"))
    }
}

/// A fresh 16-byte nonce, standard base64: 8 random bytes, then `NONCE_MARKER`.
pub fn fresh_nonce() -> String {
    let mut n = [0u8; 16];
    OsRng.fill_bytes(&mut n[..8]);
    n[8..].copy_from_slice(NONCE_MARKER);
    B64.encode(n)
}

/// `upper_hex(SHA-256(eph_pub_raw ‖ ascii(boot_id))[:4])` as `XXXX-XXXX` (§5).
pub fn comparison_code(eph_pub_raw: &[u8], boot_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(eph_pub_raw);
    h.update(boot_id.as_bytes());
    let d = hex::encode_upper(&h.finalize()[..4]);
    format!("{}-{}", &d[..4], &d[4..])
}

/// `"rbkeeper-unlock-v1|" + headless_id + "|" + boot_id` (§5), or the v2 prefix (v2 §5).
pub fn hpke_info(version: Version, headless_id: &str, boot_id: &str) -> String {
    format!("{}{}|{}", version.info_prefix(), headless_id, boot_id)
}

/// One ephemeral HPKE key. The private half is RAM-only and is consumed by the first
/// `open`; `wipe` drops it early. Both KEMs' private keys zeroize on drop (guard below).
pub struct EphemeralKey<K: Kem> {
    sk: Option<K::PrivateKey>,
    pk: K::PublicKey,
}

impl<K: Kem> fmt::Debug for EphemeralKey<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralKey")
            .field("eph_pub", &self.public_b64())
            .field("has_private", &self.sk.is_some())
            .finish()
    }
}

impl<K: Kem> EphemeralKey<K> {
    pub fn generate() -> Self {
        let (sk, pk) = K::gen_keypair();
        EphemeralKey { sk: Some(sk), pk }
    }

    /// From a raw private key. Only tests use it: the vectors give the raw key, because
    /// `DeriveKeyPair(ikm)` differs between HPKE libraries for X-Wing (v2 §2).
    pub fn from_sk_bytes(sk: &[u8]) -> Option<Self> {
        let sk = K::PrivateKey::from_bytes(sk).ok()?;
        let pk = K::sk_to_pk(&sk);
        Some(EphemeralKey { sk: Some(sk), pk })
    }

    pub fn public_raw(&self) -> Vec<u8> {
        self.pk.to_bytes().to_vec()
    }

    pub fn public_b64(&self) -> String {
        B64.encode(self.public_raw())
    }

    pub fn is_spent(&self) -> bool {
        self.sk.is_none()
    }

    pub fn wipe(&mut self) {
        self.sk = None;
    }

    /// Open an `unlock_response` sealed to this key. The private key is taken out
    /// first, so it is dropped (zeroized) whether or not the open succeeds: a
    /// response that fails to open means this request is over anyway.
    pub fn open(
        &mut self,
        info: &[u8],
        aad: &[u8],
        enc_b64: &str,
        ciphertext_b64: &str,
    ) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        let sk = self.sk.take().ok_or(UnlockError::KeyGone)?;
        let enc = B64.decode(enc_b64).map_err(|_| UnlockError::Malformed("enc is not base64"))?;
        let ct = B64
            .decode(ciphertext_b64)
            .map_err(|_| UnlockError::Malformed("ciphertext is not base64"))?;
        let encapped = K::EncappedKey::from_bytes(&enc).map_err(|_| UnlockError::Malformed("enc is not a key"))?;
        let pt = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, K>(
            &OpModeR::Base,
            &sk,
            &encapped,
            info,
            &ct,
            aad,
        )
        .map_err(|_| UnlockError::OpenFailed)?;
        crate::hardening::lock_in_ram(&pt);
        // `sk` is wiped as it goes out of scope here, on success and on error.
        Ok(Zeroizing::new(pt))
    }
}

/// The two keys of one unlock, generated separately (v2 §3: the v1 key is never the
/// X25519 half of the X-Wing key). They are spent together.
#[derive(Debug)]
pub struct EphemeralKeys {
    pub v2: EphemeralKey<XWing>,
    pub v1: EphemeralKey<X25519HkdfSha256>,
}

impl EphemeralKeys {
    pub fn generate() -> Self {
        EphemeralKeys { v2: EphemeralKey::generate(), v1: EphemeralKey::generate() }
    }

    pub fn is_spent(&self) -> bool {
        self.v2.is_spent() || self.v1.is_spent()
    }

    pub fn wipe(&mut self) {
        self.v2.wipe();
        self.v1.wipe();
    }

    /// Open an approval with the key its version names. Both private keys are gone
    /// afterwards, whatever the outcome (v2 §5), and an answer in a version `offer`
    /// did not include is refused without being opened.
    pub fn open(
        &mut self,
        offer: Offer,
        headless_id: &str,
        boot_id: &str,
        request_id: &str,
        answer: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        let info = hpke_info(answer.version, headless_id, boot_id);
        let (info, aad) = (info.as_bytes(), request_id.as_bytes());
        let result = if !offer.includes(answer.version) {
            Err(UnlockError::NotOffered(answer.version))
        } else {
            match answer.version {
                Version::V2 => self.v2.open(info, aad, &answer.enc, &answer.ciphertext),
                Version::V1 => self.v1.open(info, aad, &answer.enc, &answer.ciphertext),
            }
        };
        self.wipe();
        result
    }
}

// Build-time guard: both ephemeral private keys must wipe themselves on drop, which they
// do only while the `zeroize` feature of their crate is on (see Cargo.toml). Losing it must
// fail the build. `needs_drop` would not notice: both keys have a `Drop` either way, empty
// without the feature. `ZeroizeOnDrop` is implemented only with it.
// The test `the_wipe_guard_checks_the_crates_hpke_uses` keeps these the crates hpke uses.
const _: () = {
    const fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wipes_on_drop::<x25519_dalek::StaticSecret>();
    wipes_on_drop::<x_wing::DecapsulationKey>();
};

/// What a Keeper's approval carries (§5 step 3). Secrets stay in `SecretString`,
/// whose `Debug` is redacted and which zeroizes on drop.
#[derive(Debug)]
pub struct UnlockPayload {
    pub device_token: SecretString,
    pub issued_at: i64,
    pub vault_format: Format,
    pub vault_password: SecretString,
}

#[derive(Deserialize)]
struct RawVault {
    format: String,
    password: SecretString,
}

#[derive(Deserialize)]
struct RawPayload {
    v: i64,
    device_token: SecretString,
    #[serde(default)]
    issued_at: i64,
    vault: RawVault,
}

impl UnlockPayload {
    pub fn parse(plaintext: &[u8]) -> Result<Self, UnlockError> {
        // serde's error text can quote input, so it is dropped, never logged.
        let raw: RawPayload = serde_json::from_slice(plaintext).map_err(|_| UnlockError::BadPayload("not the v1 JSON shape"))?;
        if raw.v != 1 {
            return Err(UnlockError::BadPayload("v is not 1"));
        }
        if raw.device_token.expose_secret().is_empty() {
            return Err(UnlockError::BadPayload("empty device_token"));
        }
        if raw.vault.password.expose_secret().is_empty() {
            return Err(UnlockError::BadPayload("empty vault password"));
        }
        let vault_format = Format::parse(&raw.vault.format).map_err(|_| UnlockError::BadPayload("unsupported vault format"))?;
        crate::hardening::lock_in_ram(raw.device_token.expose_secret().as_bytes());
        crate::hardening::lock_in_ram(raw.vault.password.expose_secret().as_bytes());
        Ok(UnlockPayload {
            device_token: raw.device_token,
            issued_at: raw.issued_at,
            vault_format,
            vault_password: raw.vault.password,
        })
    }
}

/// The sealed part of an approval.
#[derive(Debug, PartialEq, Eq)]
pub struct Sealed {
    pub version: Version,
    pub enc: String,
    pub ciphertext: String,
}

/// The two answers the headless socket can carry before it closes.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Approved(Sealed),
    Denied,
    /// `unlock_resolved` with `timeout` / `cancelled` (or any other status).
    Resolved(String),
}

/// Parse a frame on the headless socket after `unlock_pending`, checking that it
/// names our request (§8 step 1).
pub fn parse_answer(text: &str, request_id: &str) -> Result<Option<Answer>, UnlockError> {
    let v: Value = serde_json::from_str(text).map_err(|_| UnlockError::Malformed("not JSON"))?;
    let ty = v.get("type").and_then(Value::as_str).unwrap_or("");
    if ty != "unlock_response" && ty != "unlock_resolved" {
        return Ok(None);
    }
    if v.get("request_id").and_then(Value::as_str) != Some(request_id) {
        return Err(UnlockError::WrongRequest);
    }
    if ty == "unlock_resolved" {
        let status = v.get("status").and_then(Value::as_str).unwrap_or("").to_string();
        return Ok(Some(Answer::Resolved(status)));
    }
    if v.get("denied").and_then(Value::as_bool) == Some(true) {
        return Ok(Some(Answer::Denied));
    }
    let version = match v.get("v") {
        None => Version::V1,
        Some(n) if n.as_u64() == Some(2) => Version::V2,
        Some(_) => return Err(UnlockError::Malformed("unknown v")),
    };
    let enc = v.get("enc").and_then(Value::as_str).ok_or(UnlockError::Malformed("no enc"))?;
    let ct = v.get("ciphertext").and_then(Value::as_str).ok_or(UnlockError::Malformed("no ciphertext"))?;
    Ok(Some(Answer::Approved(Sealed { version, enc: enc.to_string(), ciphertext: ct.to_string() })))
}

/// Parse the server's `unlock_pending` frame.
pub fn parse_pending(text: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text).ok()?;
    if v.get("type").and_then(Value::as_str) != Some("unlock_pending") {
        return None;
    }
    let rid = v.get("request_id").and_then(Value::as_str)?;
    if rid.is_empty() || rid.len() > 256 {
        return None;
    }
    Some(rid.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/rbkeeper-unlock-v1-vectors.json")).unwrap()
    }

    fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
        let mut cur = v;
        for p in path {
            cur = &cur[*p];
        }
        cur.as_str().unwrap_or_else(|| panic!("missing {:?}", path))
    }

    fn identity() -> Identity {
        let v = vectors();
        Identity::from_seed(&hex::decode(s(&v, &["identity", "ed25519_seed_hex"])).unwrap().try_into().unwrap())
    }

    fn vector_fields() -> RequestFields {
        let v = vectors();
        let f = &v["unlock_request"]["frame"];
        RequestFields {
            version: Version::V1,
            headless_id: s(f, &["headless_id"]).into(),
            boot_id: s(f, &["boot_id"]).into(),
            eph_pub: s(f, &["eph_pub"]).into(),
            ts: f["ts"].as_i64().unwrap(),
            nonce: s(f, &["nonce"]).into(),
        }
    }

    #[test]
    fn signing_bytes_match_part_1_canonicalisation() {
        let v = vectors();
        let bytes = vector_fields().signing_bytes().unwrap();
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), s(&v, &["unlock_request", "signing_bytes_utf8"]));
        assert_eq!(hex::encode(&bytes), s(&v, &["unlock_request", "signing_bytes_hex"]));
    }

    #[test]
    fn signed_frame_matches_the_vector_and_verifies() {
        let v = vectors();
        let frame: Value = serde_json::from_str(&vector_fields().signed_frame(&identity(), None).unwrap()).unwrap();
        assert_eq!(frame, v["unlock_request"]["frame"]);
        assert_eq!(frame.as_object().unwrap().len(), 7);
        assert_eq!(frame["sig"], v["unlock_request"]["sig"]);

        let pk: [u8; 32] = B64.decode(s(&v, &["identity", "ed25519_pub"])).unwrap().try_into().unwrap();
        let vk = VerifyingKey::from_bytes(&pk).unwrap();
        let sig: [u8; 64] = B64.decode(s(&frame, &["sig"])).unwrap().try_into().unwrap();
        vk.verify(&vector_fields().signing_bytes().unwrap(), &Signature::from_bytes(&sig)).unwrap();
    }

    #[test]
    fn non_ascii_and_control_characters_are_refused() {
        let mut f = vector_fields();
        f.boot_id = "6f9619ff\u{e9}".into();
        assert_eq!(f.signing_bytes(), Err(UnlockError::BadField("boot_id")));
        let mut f = vector_fields();
        f.nonce = "a\nb".into();
        assert_eq!(f.signing_bytes(), Err(UnlockError::BadField("nonce")));
    }

    #[test]
    fn comparison_code_and_info_match_the_vectors() {
        let v = vectors();
        let f = vector_fields();
        let raw = B64.decode(&f.eph_pub).unwrap();
        assert_eq!(comparison_code(&raw, &f.boot_id), s(&v, &["unlock_request", "comparison_code"]));
        assert_eq!(hpke_info(Version::V1, &f.headless_id, &f.boot_id), s(&v, &["hpke", "info_utf8"]));
    }

    type V1Key = EphemeralKey<X25519HkdfSha256>;
    type V2Key = EphemeralKey<XWing>;

    fn sk(v: &Value, section: &str) -> Vec<u8> {
        hex::decode(s(v, &[section, "recipient_sk_hex"])).unwrap()
    }

    fn approval(v: &Value, section: &str) -> Sealed {
        let resp = v[section]["unlock_response"].to_string();
        match parse_answer(&resp, s(v, &[section, "aad_utf8"])).unwrap() {
            Some(Answer::Approved(sealed)) => sealed,
            other => panic!("vector response is an approval, not {:?}", other),
        }
    }

    #[test]
    fn hpke_open_of_the_shared_vector_then_the_key_is_gone() {
        let v = vectors();
        let mut ek = V1Key::from_sk_bytes(&sk(&v, "hpke")).unwrap();
        assert_eq!(ek.public_b64(), s(&v, &["hpke", "recipient_pk"]));
        let sealed = approval(&v, "hpke");
        assert_eq!(sealed.version, Version::V1);
        let (info, rid) = (s(&v, &["hpke", "info_utf8"]), s(&v, &["hpke", "aad_utf8"]));
        let pt = ek.open(info.as_bytes(), rid.as_bytes(), &sealed.enc, &sealed.ciphertext).unwrap();
        assert_eq!(std::str::from_utf8(&pt).unwrap(), s(&v, &["hpke", "plaintext_utf8"]));
        assert!(ek.is_spent(), "EK must be zeroized after opening");
        assert_eq!(ek.open(info.as_bytes(), rid.as_bytes(), &sealed.enc, &sealed.ciphertext), Err(UnlockError::KeyGone));

        let payload = UnlockPayload::parse(&pt).unwrap();
        assert_eq!(payload.vault_format, Format::Pbkdf2V2);
        assert_eq!(payload.issued_at, 1793000042);
        let dbg = format!("{:?}", payload);
        assert!(!dbg.contains("TEST-VECTOR-ONLY"), "Debug must not show secrets: {}", dbg);
    }

    #[test]
    fn hpke_open_fails_with_the_wrong_aad_or_info() {
        let v = vectors();
        let enc = s(&v, &["hpke", "enc"]);
        let ct = s(&v, &["hpke", "ciphertext"]);
        let info = s(&v, &["hpke", "info_utf8"]);
        let mut ek = V1Key::from_sk_bytes(&sk(&v, "hpke")).unwrap();
        assert_eq!(ek.open(info.as_bytes(), b"req_other", enc, ct), Err(UnlockError::OpenFailed));
        assert!(ek.is_spent(), "a failed open also spends the key");
        let mut ek = V1Key::from_sk_bytes(&sk(&v, "hpke")).unwrap();
        let other_boot = hpke_info(Version::V1, s(&v, &["identity", "headless_id"]), "00000000-0000-0000-0000-000000000000");
        assert_eq!(ek.open(other_boot.as_bytes(), s(&v, &["hpke", "aad_utf8"]).as_bytes(), enc, ct), Err(UnlockError::OpenFailed));
    }

    // ── v2: the shared vectors of rbkeeper-unlock-v2 ──

    fn vectors_v2() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/rbkeeper-unlock-v2-vectors.json")).unwrap()
    }

    fn vector_fields_v2(v: &Value) -> RequestFields {
        let f = &v["unlock_request_v2"]["frame"];
        RequestFields {
            version: Version::V2,
            headless_id: s(f, &["headless_id"]).into(),
            boot_id: s(f, &["boot_id"]).into(),
            eph_pub: s(f, &["eph_pub"]).into(),
            ts: f["ts"].as_i64().unwrap(),
            nonce: s(f, &["nonce"]).into(),
        }
    }

    fn vector_keys(v: &Value) -> EphemeralKeys {
        EphemeralKeys {
            v2: V2Key::from_sk_bytes(&sk(v, "hpke_v2")).unwrap(),
            v1: V1Key::from_sk_bytes(&sk(v, "hpke_v1_answer")).unwrap(),
        }
    }

    fn open_vector(v: &Value, keys: &mut EphemeralKeys, offer: Offer, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        let f = &v["unlock_request_v2"]["frame"];
        keys.open(offer, s(f, &["headless_id"]), s(f, &["boot_id"]), s(v, &["hpke_v2", "aad_utf8"]), sealed)
    }

    #[test]
    fn v2_signing_bytes_signatures_and_frame_match_the_vectors() {
        let v = vectors_v2();
        let r = &v["unlock_request_v2"];
        let seed = hex::decode(s(&v, &["identity", "ed25519_seed_hex"])).unwrap().try_into().unwrap();
        let id = Identity::from_seed(&seed);
        assert_eq!(id.headless_id(), s(&v, &["identity", "headless_id"]));

        let f = vector_fields_v2(&v);
        assert_eq!(std::str::from_utf8(&f.signing_bytes().unwrap()).unwrap(), s(r, &["signing_bytes_utf8"]));
        let offer = RequestFields { version: Version::V1, eph_pub: s(r, &["frame", "v1", "eph_pub"]).into(), ..f.clone() };
        assert_eq!(std::str::from_utf8(&offer.signing_bytes().unwrap()).unwrap(), s(r, &["v1_offer_signing_bytes_utf8"]));

        // Ed25519 is deterministic, so equal frames mean both signatures are equal.
        let frame: Value = serde_json::from_str(&f.signed_frame(&id, Some(&offer.eph_pub)).unwrap()).unwrap();
        assert_eq!(frame, r["frame"]);
        // Without the offer: the same frame less its `v1` member.
        let mut bare = r["frame"].clone();
        bare.as_object_mut().unwrap().remove("v1");
        let frame: Value = serde_json::from_str(&f.signed_frame(&id, None).unwrap()).unwrap();
        assert_eq!(frame, bare);
    }

    #[test]
    fn v2_comparison_codes_and_public_keys_match_the_vectors() {
        let v = vectors_v2();
        let (keys, boot) = (vector_keys(&v), vector_fields_v2(&v).boot_id);
        assert_eq!(keys.v2.public_raw().len(), 1216);
        assert_eq!(keys.v2.public_b64(), s(&v, &["unlock_request_v2", "frame", "eph_pub"]));
        assert_eq!(keys.v1.public_b64(), s(&v, &["unlock_request_v2", "frame", "v1", "eph_pub"]));
        assert_eq!(comparison_code(&keys.v2.public_raw(), &boot), s(&v, &["unlock_request_v2", "comparison_code"]));
        assert_eq!(comparison_code(&keys.v1.public_raw(), &boot), s(&v, &["unlock_request_v2", "v1_offer_comparison_code"]));
    }

    #[test]
    fn both_vector_answers_open_with_the_key_of_their_version() {
        let v = vectors_v2();
        for (section, version) in [("hpke_v2", Version::V2), ("hpke_v1_answer", Version::V1)] {
            let sealed = approval(&v, section);
            assert_eq!(sealed.version, version);
            let f = vector_fields_v2(&v);
            assert_eq!(hpke_info(version, &f.headless_id, &f.boot_id), s(&v, &[section, "info_utf8"]));
            let mut keys = vector_keys(&v);
            let pt = open_vector(&v, &mut keys, Offer::V2AndV1, &sealed).unwrap();
            assert_eq!(std::str::from_utf8(&pt).unwrap(), s(&v, &[section, "plaintext_utf8"]));
            UnlockPayload::parse(&pt).unwrap();
            assert!(keys.v2.is_spent() && keys.v1.is_spent(), "one answer spends both keys");
        }
    }

    #[test]
    fn an_answer_in_a_version_that_was_not_offered_is_refused() {
        let v = vectors_v2();
        // The keys at hand would open both answers; only the offer forbids it.
        for (section, offer, version) in [("hpke_v1_answer", Offer::V2, Version::V1), ("hpke_v2", Offer::V1, Version::V2)] {
            let mut keys = vector_keys(&v);
            assert_eq!(open_vector(&v, &mut keys, offer, &approval(&v, section)), Err(UnlockError::NotOffered(version)));
            assert!(keys.v2.is_spent() && keys.v1.is_spent());
        }
    }

    #[test]
    fn a_relabelled_answer_does_not_open_and_spends_both_keys() {
        let v = vectors_v2();
        for (section, version) in [("hpke_v2", Version::V1), ("hpke_v1_answer", Version::V2)] {
            let mut keys = vector_keys(&v);
            let sealed = Sealed { version, ..approval(&v, section) };
            assert!(open_vector(&v, &mut keys, Offer::V2AndV1, &sealed).is_err());
            assert!(keys.v2.is_spent() && keys.v1.is_spent());
        }
        // Only an absent `v` means v1, and only the number 2 means v2.
        for bad in [json!(1), json!(3), json!("2"), Value::Null] {
            let mut resp = v["hpke_v2"]["unlock_response"].clone();
            resp["v"] = bad;
            assert_eq!(parse_answer(&resp.to_string(), s(&v, &["hpke_v2", "aad_utf8"])), Err(UnlockError::Malformed("unknown v")));
        }
    }

    #[test]
    fn every_nonce_is_eight_random_bytes_and_the_marker() {
        let v = vectors_v2();
        assert_eq!(NONCE_MARKER.as_slice(), s(&v, &["nonce_marker_utf8"]).as_bytes());
        let (a, b) = (B64.decode(fresh_nonce()).unwrap(), B64.decode(fresh_nonce()).unwrap());
        for n in [&a, &b] {
            assert_eq!(n.len(), 16);
            assert_eq!(&n[8..], NONCE_MARKER);
        }
        assert_ne!(a[..8], b[..8]);
    }

    #[test]
    fn the_v1_key_is_not_the_x25519_half_of_the_x_wing_key() {
        let keys = EphemeralKeys::generate();
        assert_ne!(keys.v2.public_raw()[1184..], keys.v1.public_raw()[..]);
    }

    /// The build-time guard names `x25519_dalek` and `x_wing` directly. It says something
    /// about hpke's keys only while hpke resolves to the same copies, so a second version
    /// of either in the lock file has to be noticed.
    #[test]
    fn the_wipe_guard_checks_the_crates_hpke_uses() {
        let lock = include_str!("../Cargo.lock");
        for name in ["x-wing", "x25519-dalek"] {
            assert_eq!(lock.matches(&format!("name = \"{}\"\n", name)).count(), 1, "{}", name);
        }
    }

    #[test]
    fn answers_for_another_request_are_refused() {
        let deny = r#"{"type":"unlock_response","request_id":"req_b","denied":true}"#;
        assert_eq!(parse_answer(deny, "req_a"), Err(UnlockError::WrongRequest));
        assert_eq!(parse_answer(deny, "req_b"), Ok(Some(Answer::Denied)));
        let to = r#"{"type":"unlock_resolved","request_id":"req_a","status":"timeout"}"#;
        assert_eq!(parse_answer(to, "req_a"), Ok(Some(Answer::Resolved("timeout".into()))));
        assert_eq!(parse_answer(r#"{"type":"ping"}"#, "req_a"), Ok(None));
        assert_eq!(parse_pending(r#"{"type":"unlock_pending","request_id":"req_x"}"#), Some("req_x".into()));
        assert_eq!(parse_pending(r#"{"type":"unlock_pending"}"#), None);
    }

    #[test]
    fn payload_validation() {
        let ok = br#"{"device_token":"t","issued_at":1,"v":1,"vault":{"format":"aesgcm-sha256-v2","password":"p"}}"#;
        assert_eq!(UnlockPayload::parse(ok).unwrap().vault_format, Format::Sha256V2);
        for bad in [
            &br#"{"device_token":"t","v":2,"vault":{"format":"aesgcm-sha256-v2","password":"p"}}"#[..],
            br#"{"device_token":"","v":1,"vault":{"format":"aesgcm-sha256-v2","password":"p"}}"#,
            br#"{"device_token":"t","v":1,"vault":{"format":"aesgcm-sha256-v1","password":"p"}}"#,
            br#"{"device_token":"t","v":1,"vault":{"format":"aesgcm-sha256-v2","password":""}}"#,
            br#"not json"#,
        ] {
            assert!(UnlockPayload::parse(bad).is_err());
        }
    }
}

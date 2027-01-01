//! A mock HEM and broker on 127.0.0.1 for the offline tests (hem-sdk-js
//! `test/sdk.test.mjs` `handle`). One device boot at a time: a reboot gives a
//! new `spk` and refuses every token issued before it (401), as the firmware
//! does. The login is checked for real: the eJWT's HMAC with
//! `X25519(spk_sk, iss)`.

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::auth::{from_b64, jwt_parse, to_b64};
use crate::broker::Broker;
use crate::hem::{Hem, HemOptions};
use crate::tokens::Authorize;

/// One request as the mock saw it.
#[derive(Clone, Debug)]
pub(crate) struct Logged {
    pub method: String,
    pub path: String,
    pub auth: Option<String>,
    pub body: Value,
}

pub(crate) struct State {
    pub eid: String,
    pub boot: u64,
    spk_sk: StaticSecret,
    pub spk: String,
    /// After a boot the device has no clock until the check-in: the login challenge is 403.
    pub clock_unset: bool,
    pub log: Vec<Logged>,
}

impl State {
    fn boot(&mut self, boot: u64) {
        self.boot = boot;
        self.spk_sk = StaticSecret::from([boot as u8 + 1; 32]);
        self.spk = to_b64(PublicKey::from(&self.spk_sk).as_bytes());
    }
}

pub(crate) struct Mock {
    pub url: String,
    pub state: Arc<Mutex<State>>,
}

impl Mock {
    pub(crate) async fn start() -> Mock {
        let mut st = State {
            eid: to_b64(&[7u8; 32]),
            boot: 0,
            spk_sk: StaticSecret::from([0u8; 32]),
            spk: String::new(),
            clock_unset: false,
            log: Vec::new(),
        };
        st.boot(1);
        let state = Arc::new(Mutex::new(st));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let s = state.clone();
        tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                tokio::spawn(serve(conn, s.clone()));
            }
        });
        Mock { url, state }
    }

    /// A `Hem` on this mock (plain http allowed), its broker under `/brk`.
    pub(crate) fn hem(&self, authorize: Option<Authorize>) -> Hem {
        let opts = HemOptions {
            broker: Some(Broker::new(&format!("{}/brk", self.url), None).unwrap()),
            allow_plain_http_login: true,
            authorize,
            ..Default::default()
        };
        Hem::new(&self.url, opts).unwrap()
    }

    pub(crate) fn reboot(&self) {
        let mut st = self.state.lock().unwrap();
        let next = st.boot + 1;
        st.boot(next);
    }

    pub(crate) fn boot(&self) -> u64 {
        self.state.lock().unwrap().boot
    }

    pub(crate) fn log(&self) -> Vec<Logged> {
        self.state.lock().unwrap().log.clone()
    }

    /// The scope of every `POST /api/auth/token` so far.
    pub(crate) fn auth_posts(&self) -> Vec<Value> {
        self.log()
            .iter()
            .filter(|e| e.method == "POST" && e.path == "/api/auth/token")
            .filter_map(|e| e.body.get("auth").and_then(Value::as_str).and_then(jwt_parse))
            .map(|p| p["scope"].clone())
            .collect()
    }

    /// A token as the device would have issued it in boot `boot`.
    pub(crate) fn token_of_boot(&self, boot: u64) -> String {
        fake_jwt(&json!({ "scope": "keymgmt:list", "exp": 4_000_000_000u64, "sub": "U", "boot": boot }))
    }
}

fn fake_jwt(payload: &Value) -> String {
    format!("eyJhbGciOiJub25lIn0.{}.c2ln", URL_SAFE_NO_PAD.encode(payload.to_string()))
}

async fn serve(mut conn: TcpStream, state: Arc<Mutex<State>>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let Ok(n) = conn.read(&mut chunk).await else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (method, path) = (first.next().unwrap_or_default().to_owned(), first.next().unwrap_or_default().to_owned());
    let mut len = 0usize;
    let mut auth = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(0),
                "authorization" => auth = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }
    while buf.len() < head_end + len {
        let Ok(n) = conn.read(&mut chunk).await else { return };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body: Value = serde_json::from_slice(&buf[head_end..]).unwrap_or(Value::Null);
    let (status, answer) = {
        let mut st = state.lock().unwrap();
        st.log.push(Logged { method: method.clone(), path: path.clone(), auth: auth.clone(), body: body.clone() });
        handle(&st, &method, &path, auth.as_deref(), &body)
    };
    let text = answer.to_string();
    let res = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = conn.write_all(res.as_bytes()).await;
    let _ = conn.shutdown().await;
}

fn handle(st: &State, method: &str, path: &str, auth: Option<&str>, body: &Value) -> (u16, Value) {
    let token = auth.map(|a| a.trim_start_matches("Bearer "));
    // A token carries the boot it was issued in; one of another boot is refused.
    let stale = token.and_then(jwt_parse).and_then(|p| p.get("boot").and_then(Value::as_u64)).is_some_and(|b| b != st.boot);
    if stale {
        return (401, json!({ "error": "token of another boot" }));
    }
    let needs_token = path.starts_with("/api/system/config")
        || path.starts_with("/api/keymgmt/list")
        || path.starts_with("/api/keymgmt/get")
        || path == "/api/keymgmt/update"
        || path == "/api/auth/ext/mac";
    if needs_token && token.is_none() {
        return (401, json!({ "error": "no token" }));
    }
    match (method, path) {
        (_, "/api/auth/token") if st.clock_unset => (403, json!({ "error": "the clock is not set" })),
        ("GET", "/api/auth/token") => (200, json!({ "eid": st.eid, "spk": st.spk, "jti": "jti-1" })),
        ("POST", "/api/auth/token") => match check_ejwt(st, body.get("auth").and_then(Value::as_str).unwrap_or("")) {
            Some(p) => {
                let mut t = json!({ "scope": p["scope"], "exp": p["exp"], "sub": "U", "boot": st.boot });
                if let Some(c) = p.get("ctx") {
                    t["ctx"] = c.clone();
                }
                (200, json!({ "token": fake_jwt(&t) }))
            }
            None => (401, json!({ "error": "bad signature" })),
        },
        ("GET", "/api/system/config") => (200, json!({ "eid": st.eid, "user": "Ann" })),
        ("GET", p) if p.starts_with("/api/keymgmt/list/") => (200, json!({ "list": [], "total": 0, "listed": 0 })),
        ("POST", "/api/keymgmt/search") => (200, json!({ "list": [], "total": 0, "listed": 0 })),
        ("GET", p) if p.starts_with("/api/keymgmt/get/") => {
            (200, json!({ "label": "k", "type": "ATT,PKEY,ExDSA,ED25519", "pubkey": to_b64(&[1u8; 32]) }))
        }
        // 400 for neither field (API 1.3), otherwise an empty answer.
        ("POST", "/api/keymgmt/update") if body.get("label").is_none() && body.get("descr").is_none() => {
            (400, json!({ "error": "nothing to change" }))
        }
        ("POST", "/api/keymgmt/update") => (200, Value::Null),
        ("POST", "/api/auth/ext/mac") => (200, json!({ "nonce": "NONCE", "mac": "MAC", "eid": st.eid })),
        ("POST", "/brk/notify/session") => (200, json!({ "epk": format!("EPK-{}", st.eid), "paired": true })),
        ("POST", "/brk/notify/subscribers/test") if body["pid"] == "GONE" => (409, json!({ "e": "token" })),
        ("POST", "/brk/notify/subscribers/test") => (200, json!({ "sent": true })),
        _ => (404, json!({ "error": format!("unmocked {method} {path}") })),
    }
}

/// The eJWT's payload if its HMAC is right for this boot: the key is
/// `X25519(spk_sk, iss)`, the same `K_s` the SDK signs with.
fn check_ejwt(st: &State, ejwt: &str) -> Option<Value> {
    let (input, sig) = ejwt.rsplit_once('.')?;
    let payload = jwt_parse(ejwt)?;
    let iss: [u8; 32] = from_b64(payload.get("iss")?.as_str()?).ok()?.try_into().ok()?;
    let k = st.spk_sk.diffie_hellman(&PublicKey::from(iss));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(k.as_bytes()).ok()?;
    mac.update(input.as_bytes());
    mac.verify_slice(&URL_SAFE_NO_PAD.decode(sig).ok()?).ok()?;
    (payload.get("aud")?.as_str()? == st.spk).then_some(payload)
}

//! The device (hem-sdk-js `HEM`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::auth::{check_token_ctx, derive_x25519, jwt_parse, now_unix, Challenge, Scope, SessionKey, TokenCache};
use crate::broker::{Broker, DEFAULT_BROKER_URL};
use crate::error::{HemError, Result};
use crate::http::Http;
use crate::limits::{REMOTE_NOTE, REMOTE_TTL_MAX, REMOTE_TTL_MIN, TOKEN_CTX};
use crate::tokens::{required_scopes, Authorize, Token};

/// DEV-535: a token is good for one device boot. Before a cached one is used
/// the boot is checked at most this often: the `spk` of a login challenge
/// (`GET /api/auth/token`) - a new one is a new boot (hem-sdk-js `BOOT_CHECK_MS`).
const BOOT_CHECK: Duration = Duration::from_secs(10);
/// The challenge of that check gives up after this (hem-sdk-js `timeoutMs: 5000`).
const BOOT_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Options for [`Hem::new`].
#[derive(Clone, Debug, Default)]
pub struct HemOptions {
    /// The broker to use; `None` = api.encedo.com.
    pub broker: Option<Broker>,
    /// Per-request timeout (`HemError` code `timeout`); `None` = no limit.
    pub timeout: Option<Duration>,
    /// DEV-532: how long a remembered password lasts, from the password
    /// entry; `None` = until the device's next boot or [`Hem::clear_keys`].
    pub key_cache_ttl: Option<Duration>,
    /// DEV-532: allow password login over plain `http://`. There `iss` and the
    /// HMAC on the wire let an observer test password guesses offline, so it
    /// is refused (`plain_http_login`) unless this is set.
    pub allow_plain_http_login: bool,
    /// DEV-535: how a method called with [`Token::Auto`] gets a token when
    /// none is cached for any scope it accepts and no password is remembered
    /// for this device boot (or the login challenge is refused with 403).
    /// `None`: such a call fails with `auth_password_required`.
    pub authorize: Option<Authorize>,
}

/// Options for [`Hem::authorize_password`].
#[derive(Clone, Debug)]
pub struct AuthOptions {
    /// Requested token lifetime; the device's own default without one is 60 s.
    pub exp_seconds: u32,
    /// Remember the password for the scopes that follow (no password again):
    /// as the per-boot secret `K_s`, until the device's next boot, the
    /// `key_cache_ttl` or [`Hem::clear_keys`] (DEV-532). Tokens are cached
    /// either way.
    pub remember: bool,
    /// 1..64 bytes of UTF-8, copied into the token.
    pub ctx: Option<String>,
}

impl Default for AuthOptions {
    fn default() -> Self {
        Self { exp_seconds: 300, remember: true, ctx: None }
    }
}

/// DEV-535: what the SDK knows of the device boot, and the tokens it picked.
#[derive(Default)]
struct Boot {
    seen_at: Option<Instant>,            // the device last showed its boot: a challenge's spk, or a token it issued
    spk: Option<String>,                 // the spk of the boot the cached tokens belong to (a new one = a reboot)
    picked: HashMap<String, Vec<Scope>>, // token the SDK picked -> the scopes it was for (a 401 asks again)
    renewed: HashMap<String, String>,    // token refused with 401 -> its replacement, for the same call's next request
}

/// One HEM device.
pub struct Hem {
    base_url: String,
    http: Http,
    broker: Broker,
    tokens: Mutex<TokenCache>,
    keys: Mutex<Option<SessionKey>>, // DEV-532: K_s of this device boot, not the derived key
    key_cache_ttl: Option<Duration>,
    allow_plain_http_login: bool,
    authorize: Option<Authorize>, // DEV-535
    boot: Mutex<Boot>,            // DEV-535
}

impl Hem {
    /// `url` is the device base URL, e.g. `https://my.ence.do`.
    pub fn new(url: &str, opts: HemOptions) -> Result<Self> {
        let broker = match opts.broker {
            Some(b) => b,
            None => Broker::new(DEFAULT_BROKER_URL, opts.timeout)?,
        };
        Ok(Self {
            base_url: url.trim_end_matches('/').to_owned(),
            http: Http::new("HEM", opts.timeout)?,
            broker,
            tokens: Mutex::new(TokenCache::default()),
            keys: Mutex::new(None),
            key_cache_ttl: opts.key_cache_ttl,
            allow_plain_http_login: opts.allow_plain_http_login,
            authorize: opts.authorize,
            boot: Mutex::new(Boot::default()),
        })
    }

    /// The broker this instance uses for every api.encedo.com call.
    pub fn broker(&self) -> &Broker {
        &self.broker
    }

    /// A device request. DEV-535: a token the SDK picked that the device
    /// refuses with 401 (it rebooted, or the token ran out on the way) is
    /// dropped and the request sent once more with a new one; a token the
    /// caller passed is the caller's to renew.
    pub(crate) async fn req(&self, method: Method, path: &str, body: Option<&Value>, token: Option<&str>) -> Result<Value> {
        // replaced earlier in the same call
        let token = token.map(|t| self.boot.lock().unwrap().renewed.get(t).cloned().unwrap_or_else(|| t.to_owned()));
        let err = match self.send(method.clone(), path, body, token.as_deref(), None).await {
            Err(e) if e.code == "http_401" => e,
            r => return r,
        };
        let Some(token) = token else { return Err(err) };
        let picked = self.boot.lock().unwrap().picked.remove(&token);
        let Some(alternatives) = picked else { return Err(err) };
        self.tokens.lock().unwrap().remove(&token);
        let fresh = self.obtain(&alternatives[0]).await?;
        {
            let mut boot = self.boot.lock().unwrap();
            boot.picked.insert(fresh.clone(), alternatives);
            boot.renewed.insert(token, fresh.clone());
        }
        self.send(method, path, body, Some(&fresh), None).await
    }

    /// A device request as it is: no renewal.
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        token: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        self.http.send(method, &url, body, token, timeout).await.map(|(_, data)| data)
    }

    // -- Caches ---------------------------------------------------------------

    /// Forget the remembered password and every cached token (logout).
    pub fn clear_keys(&self) {
        *self.keys.lock().unwrap() = None;
        self.tokens.lock().unwrap().clear();
        let mut boot = self.boot.lock().unwrap(); // DEV-535
        boot.picked.clear();
        boot.renewed.clear();
    }

    /// Drop every cached token.
    pub fn clear_cache(&self) {
        self.tokens.lock().unwrap().clear();
    }

    /// Cache a token the device just issued (hem-sdk-js `#cacheStore`).
    fn cache_store(&self, scope: &Scope, token: &str, ctx: Option<&str>) {
        self.tokens.lock().unwrap().store(scope, token, ctx, now_unix());
        // DEV-535: a token just issued shows the device's current boot
        self.boot.lock().unwrap().seen_at = Some(Instant::now());
    }

    // -- Tokens the SDK picks itself (DEV-535) ----------------------------------

    /// The token for `method` (naming `kid`, if any): the caller's
    /// ([`Token::Bearer`], [`Token::Anonymous`] = none), otherwise a cached
    /// token holding any scope the call accepts, otherwise one obtained for
    /// the first of them (hem-sdk-js `#auto`).
    pub(crate) async fn auto(&self, token: Token<'_>, method: &str, kid: &str) -> Result<Option<String>> {
        match token {
            Token::Bearer(t) => return Ok(Some(t.to_owned())),
            Token::Anonymous => return Ok(None),
            Token::Auto => {}
        }
        let alternatives = required_scopes(method, kid).expect("every method calling auto is in REQUIRED_SCOPES");
        self.boot_check().await;
        let now = now_unix();
        let hit = {
            let mut cache = self.tokens.lock().unwrap();
            alternatives.iter().find_map(|s| cache.find(s, None, now))
        };
        let token = match hit {
            Some(t) => t,
            None => self.obtain(&alternatives[0]).await?,
        };
        self.boot.lock().unwrap().picked.insert(token.clone(), alternatives);
        Ok(Some(token))
    }

    /// A new token for `scope`: the password remembered for this boot, else
    /// [`HemOptions::authorize`].
    async fn obtain(&self, scope: &Scope) -> Result<String> {
        let err = match self.authorize_password(None, scope.clone(), AuthOptions::default()).await {
            Ok(t) => return Ok(t),
            Err(e) => e,
        };
        // 403: the device gives no token now - after a boot its clock is not set
        // until the check-in (a broker call, so the application's: the callback).
        let hand_over = err.code == "auth_password_required" || err.code == "http_403";
        let (true, Some(authorize)) = (hand_over, &self.authorize) else { return Err(err) };
        let token = authorize.call(self, scope.clone()).await?;
        if token.is_empty() {
            return Err(HemError::new(
                "auth_password_required",
                format!("No token for {}", scope.values().join(", ")),
            ));
        }
        Ok(token)
    }

    /// Did the device reboot since the cached tokens were issued? Asks for the
    /// login challenge (`GET /api/auth/token`, no token, nothing kept on the
    /// device: its `jti` is an HMAC of the time) when the device has shown
    /// nothing of its boot for `BOOT_CHECK` and there is something to lose: a
    /// new `spk` is a new boot, every token of the old one is worthless (owner,
    /// 2026-11-25). A device that does not answer leaves the cache alone.
    async fn boot_check(&self) {
        let tokens = !self.tokens.lock().unwrap().is_empty();
        let key = self.keys.lock().unwrap().is_some();
        if !tokens && !key {
            return;
        }
        if self.boot.lock().unwrap().seen_at.is_some_and(|t| t.elapsed() < BOOT_CHECK) {
            return;
        }
        if let Ok(challenge) = self.send(Method::GET, "/api/auth/token", None, None, Some(BOOT_CHECK_TIMEOUT)).await {
            self.see_spk(challenge.get("spk").and_then(Value::as_str));
        }
    }

    /// The device's `spk`, from a login challenge: the X25519 key it makes at
    /// power-up, so another one than the cached tokens were issued under means
    /// it rebooted - they and the password remembered for the old boot are dropped.
    fn see_spk(&self, spk: Option<&str>) {
        let Some(spk) = spk.filter(|s| !s.is_empty()) else { return };
        let rebooted = {
            let mut boot = self.boot.lock().unwrap();
            boot.seen_at = Some(Instant::now());
            let rebooted = boot.spk.as_deref().is_some_and(|old| old != spk);
            if rebooted {
                boot.picked.clear();
                boot.renewed.clear();
            }
            boot.spk = Some(spk.to_owned());
            rebooted
        };
        if rebooted {
            self.tokens.lock().unwrap().clear();
            let mut keys = self.keys.lock().unwrap();
            if keys.as_ref().is_some_and(|k| k.spk() != spk) {
                *keys = None;
            }
        }
    }

    // -- System ---------------------------------------------------------------

    /// `GET /api/system/version`. No token needed.
    pub async fn get_version(&self, token: Option<&str>) -> Result<Value> {
        self.req(Method::GET, "/api/system/version", None, token).await
    }

    /// `GET /api/system/status`. No token needed.
    pub async fn get_status(&self) -> Result<Value> {
        self.req(Method::GET, "/api/system/status", None, None).await
    }

    /// The 3-step check-in: device challenge, broker counter-signature, device
    /// clock sync. Resolves with the device's step-3 answer (`status`, maybe
    /// `newfws` / `newuis`). Without a reachable broker this fails with
    /// `broker_error` or `network`; password authorisation still works after.
    pub async fn hem_checkin(&self) -> Result<Value> {
        let step1 = self.req(Method::GET, "/api/system/checkin", None, None).await?;
        if step1.get("check").is_none() {
            return Err(HemError::new("checkin_error", "HSM checkin failed (no check field)"));
        }
        let step2 = self.broker.checkin(&step1).await?;
        if step2.get("checked").is_none() {
            return Err(HemError::new("broker_error", "Broker checkin failed (no checked field)"));
        }
        let step3 = self.req(Method::POST, "/api/system/checkin", Some(&step2), None).await?;
        if step3.get("status").is_none() {
            return Err(HemError::new("checkin_error", "HSM checkin step 3 failed (no status field)"));
        }
        Ok(step3)
    }

    // -- Authorisation: password ----------------------------------------------

    /// Authenticate with the local password and get a scoped JWT.
    ///
    /// `password` `None` reuses the password a previous call remembered - as
    /// the per-boot secret `K_s` (DEV-532): only for the same device boot
    /// (`eid`, `spk`) and within `key_cache_ttl`, else it is forgotten and the
    /// call fails with `auth_password_required`. A token already cached for
    /// the scope and `ctx` is returned without asking the device - one of the
    /// device's current boot (DEV-535: the `spk` of a login challenge, read at
    /// most every 10 s, tells it; a new one drops the tokens and the password
    /// remembered for the old boot). Over plain `http://` a login fails with
    /// `plain_http_login` unless `HemOptions::allow_plain_http_login`.
    pub async fn authorize_password(
        &self,
        password: Option<&str>,
        scope: impl Into<Scope>,
        opts: AuthOptions,
    ) -> Result<String> {
        let scope = scope.into();
        scope.check()?;
        check_token_ctx(opts.ctx.as_deref())?;
        self.boot_check().await; // DEV-535: never a token of the device's previous boot
        if let Some(t) = self.tokens.lock().unwrap().find(&scope, opts.ctx.as_deref(), now_unix()) {
            return Ok(t);
        }
        //DEV-532: iss and the HMAC on the wire let an observer test password guesses
        if self.base_url.to_ascii_lowercase().starts_with("http://") && !self.allow_plain_http_login {
            return Err(HemError::new(
                "plain_http_login",
                "Password login over plain http is refused (HemOptions::allow_plain_http_login)",
            ));
        }

        // DEV-532: without a password only a remembered K_s will do; one that is
        // gone or out of its key_cache_ttl is known without asking the device.
        if password.is_none() {
            let mut remembered = self.keys.lock().unwrap();
            if !remembered.as_ref().is_some_and(SessionKey::alive) {
                *remembered = None;
                return Err(password_required());
            }
        }

        let challenge = self.send(Method::GET, "/api/auth/token", None, None, None).await?;
        let challenge: Challenge = serde_json::from_value(challenge)
            .map_err(|_| HemError::new("bad_response", "auth challenge without eid / spk / jti"))?;
        self.see_spk(Some(&challenge.spk)); // DEV-535: a new spk drops the tokens of the old boot
        let now = now_unix();
        let ctx = opts.ctx.as_deref();

        //DEV-532: what is remembered is K_s of this boot, never the derived key
        let (ejwt, fresh) = match password {
            Some(p) => {
                let p = Zeroizing::new(p.to_owned());
                let eid = challenge.eid.clone();
                let keys = tokio::task::spawn_blocking(move || derive_x25519(&p, &eid))
                    .await
                    .map_err(|e| HemError::new("auth_failed", format!("key derivation: {e}")))?;
                let session = SessionKey::new(&keys, &challenge, self.key_cache_ttl)?;
                drop(keys); // user_sk zeroized here
                (session.ejwt(&challenge, &scope, opts.exp_seconds, ctx, now)?, Some(session))
            }
            None => {
                let mut remembered = self.keys.lock().unwrap();
                match remembered.as_ref() {
                    Some(s) if s.fits(&challenge) => (s.ejwt(&challenge, &scope, opts.exp_seconds, ctx, now)?, None),
                    _ => {
                        *remembered = None; // another boot, another device, or the TTL is over
                        return Err(password_required());
                    }
                }
            }
        };

        let token = self.exchange_ejwt(&ejwt, &scope, ctx).await?;
        // Remembered only once the device took it: a wrong password is not kept.
        if let (Some(session), true) = (fresh, opts.remember) {
            *self.keys.lock().unwrap() = Some(session);
        }
        Ok(token)
    }

    /// Exchange a signed `auth` JWT for a scoped token and cache it.
    async fn exchange_ejwt(&self, ejwt: &str, scope: &Scope, ctx: Option<&str>) -> Result<String> {
        let resp = self.send(Method::POST, "/api/auth/token", Some(&json!({ "auth": ejwt })), None, None).await?;
        let token = resp
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| HemError::new("auth_failed", "No token in auth response"))?
            .to_owned();
        self.cache_store(scope, &token, ctx);
        Ok(token)
    }

    // -- Authorisation: remote (mobile authenticator via the broker) ------------

    /// Authorise on the paired phone (encedo-authenticator) through the broker
    /// and get a scoped JWT. No local secret: the phone signs.
    ///
    /// Flow (hem-sdk-js `authorizeRemote`):
    /// 1. `GET {broker}/notify/session` - an ephemeral broker key `{ epk }`;
    /// 2. `POST /api/auth/ext/request { epk.., scope, ctx?, note? }` - the device
    ///    seals the request for every paired phone;
    /// 3. `POST {broker}/notify/event/new` - `{ eventid }`, the phone is notified;
    /// 4. poll `{broker}/notify/event/check/{eventid}` (202 pending, 200 done);
    /// 5. `POST /api/auth/ext/token { authreply }` - `{ token }`.
    ///
    /// The token lifetime is the phone's answer; `opts.ttl` is where its
    /// period choice starts. A refusal on the phone is
    /// `denied`; no answer within `poll_timeout` is `timeout`. Running out of
    /// time, an error, or dropping the future withdraws the event, so the phone
    /// stops showing a request nobody waits for. The phone may approve less
    /// than was asked; a token holding a scope that was not asked for is
    /// refused here (`scope_widened`) - the firmware does not compare them.
    /// The device has to be checked in first (`hem_checkin`).
    pub async fn authorize_remote(&self, scope: impl Into<Scope>, opts: RemoteOptions) -> Result<String> {
        let scope = scope.into();
        scope.check()?;
        let ctx = remote_ctx(opts.ctx.as_deref(), opts.require, opts.ttl)?;
        if let Some(n) = &opts.note {
            if n.is_empty() || n.len() > REMOTE_NOTE {
                return Err(HemError::invalid_arg(format!(
                    "authorize_remote: note is 1..{REMOTE_NOTE} bytes of UTF-8"
                )));
            }
        }
        self.boot_check().await; // DEV-535
        if let Some(t) = self.tokens.lock().unwrap().find(&scope, ctx.as_deref(), now_unix()) {
            return Ok(t);
        }

        // Step 1: broker session key
        let mut request = self.broker.session(None).await?;
        let Some(obj) = request.as_object_mut() else {
            return Err(HemError::new("broker_error", "Broker session is not an object"));
        };
        // Step 2: the device seals the scope for every paired phone
        obj.insert("scope".into(), serde_json::to_value(&scope).expect("scope serialises"));
        if let Some(c) = &ctx {
            obj.insert("ctx".into(), Value::String(c.clone()));
        }
        if let Some(n) = &opts.note {
            obj.insert("note".into(), Value::String(n.clone()));
        }
        let challenge = self.req(Method::POST, "/api/auth/ext/request", Some(&request), None).await?;

        // Step 3: publish the challenge -> eventid
        let ev = self.broker.event_new(&challenge).await?;
        let eventid = ev
            .get("eventid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HemError::new("broker_error", "No eventid from broker"))?
            .to_owned();

        // Step 4: wait for the phone; withdraw the event unless it answered
        let mut pending = PendingEvent { broker: Some(self.broker.clone()), eventid };
        let result = self.broker.wait_event(&pending.eventid, opts.poll_interval, opts.poll_timeout).await?;
        pending.broker = None;

        // Step 5: refused, or exchange the reply for a token
        if result.get("deny").is_some_and(truthy) {
            return Err(HemError::new("denied", "Auth denied by user"));
        }
        let authreply = result
            .get("authreply")
            .filter(|v| truthy(v))
            .ok_or_else(|| HemError::new("broker_error", "Missing authreply"))?;
        let resp = self
            .req(Method::POST, "/api/auth/ext/token", Some(&json!({ "authreply": authreply })), None)
            .await?;
        let token = resp
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| HemError::new("auth_failed", "No token in ext/token response"))?
            .to_owned();

        let granted: Scope = jwt_parse(&token)
            .and_then(|p| p.get("scope").cloned())
            .and_then(|s| serde_json::from_value(s).ok())
            .unwrap_or_else(|| scope.clone());
        let asked = scope.values();
        let extra: Vec<&str> = granted.values().into_iter().filter(|s| !asked.contains(s)).collect();
        if !extra.is_empty() {
            return Err(HemError::new(
                "scope_widened",
                format!("authorize_remote: the token carries scope that was not asked for: {}", extra.join(" ")),
            ));
        }

        self.cache_store(&scope, &token, ctx.as_deref());
        Ok(token)
    }
}

fn password_required() -> HemError {
    HemError::new("auth_password_required", "Password required (no remembered password for this device boot)")
}

#[cfg(test)]
impl Hem {
    /// As if `BOOT_CHECK` had passed since the device last showed its boot
    /// (hem-sdk-js tests wait 10.5 s).
    pub(crate) fn age_boot_check(&self) {
        self.boot.lock().unwrap().seen_at = None;
    }

    pub(crate) fn cached_scopes(&self) -> Vec<Vec<String>> {
        self.tokens.lock().unwrap().scopes()
    }
}

/// What the authenticator app must ask of its user for an approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uv {
    /// `uv=bio`: a fingerprint / face at this approval.
    Bio,
    /// `uv=pin`: the app's PIN or biometrics.
    Pin,
}

/// Options for [`Hem::authorize_remote`].
#[derive(Clone, Debug)]
pub struct RemoteOptions {
    /// Copied into the token; with `require` added, 1..64 bytes of UTF-8.
    pub ctx: Option<String>,
    /// Appended to `ctx` as `uv=bio` / `uv=pin`. A request to the app, not a
    /// guarantee: what the app did is in the token's `actx`, signed by the app.
    pub require: Option<Uv>,
    /// 1..128 bytes of UTF-8 shown with the request on the phone.
    pub note: Option<String>,
    /// How long the token should live, 60..43200 seconds, appended to `ctx`
    /// (after `require`) as `ttl=<s>`: the authenticator app starts its period
    /// choice there (15 min without it), the person may choose another. The
    /// device has no field for it and cuts any token at 12 h.
    pub ttl: Option<u32>,
    pub poll_interval: Duration,
    pub poll_timeout: Duration,
}

impl Default for RemoteOptions {
    fn default() -> Self {
        Self {
            ctx: None,
            require: None,
            note: None,
            ttl: None,
            poll_interval: Duration::from_secs(2),
            poll_timeout: Duration::from_secs(60),
        }
    }
}

/// hem-sdk-js `remoteCtx`: the caller's `ctx`, `uv=..` and `ttl=<s>`, joined with ';'.
fn remote_ctx(ctx: Option<&str>, require: Option<Uv>, ttl: Option<u32>) -> Result<Option<String>> {
    let mut parts: Vec<String> = ctx.into_iter().filter(|c| !c.is_empty()).map(str::to_owned).collect();
    match require {
        Some(Uv::Bio) => parts.push("uv=bio".into()),
        Some(Uv::Pin) => parts.push("uv=pin".into()),
        None => {}
    }
    if let Some(t) = ttl {
        if !(REMOTE_TTL_MIN..=REMOTE_TTL_MAX).contains(&t) {
            return Err(HemError::invalid_arg(format!(
                "authorize_remote: ttl is a whole number of seconds, {REMOTE_TTL_MIN}..{REMOTE_TTL_MAX}"
            )));
        }
        parts.push(format!("ttl={t}"));
    }
    let out = parts.join(";");
    if out.len() > TOKEN_CTX {
        return Err(HemError::invalid_arg(format!(
            "authorize_remote: ctx is at most {TOKEN_CTX} bytes of UTF-8"
        )));
    }
    Ok((!out.is_empty()).then_some(out))
}

/// JavaScript truthiness of a JSON value (`if (result.deny)`).
pub(crate) fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// A broker event still waiting for the phone. Dropped while `broker` is set
/// (an error, a timeout, or the caller dropping the future): withdraw it.
struct PendingEvent {
    broker: Option<Broker>,
    eventid: String,
}

impl Drop for PendingEvent {
    fn drop(&mut self) {
        let Some(broker) = self.broker.take() else { return };
        let eventid = std::mem::take(&mut self.eventid);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = broker.event_delete(&eventid).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_ctx_as_js() {
        assert_eq!(remote_ctx(None, None, None).unwrap(), None);
        assert_eq!(remote_ctx(Some("app"), None, None).unwrap().as_deref(), Some("app"));
        assert_eq!(remote_ctx(None, Some(Uv::Bio), None).unwrap().as_deref(), Some("uv=bio"));
        assert_eq!(remote_ctx(Some("app"), Some(Uv::Pin), None).unwrap().as_deref(), Some("app;uv=pin"));
        assert_eq!(remote_ctx(Some(&"x".repeat(64)), Some(Uv::Bio), None).unwrap_err().code, "invalid_arg");
    }

    // hem-sdk-js fa98b12: the period asked for goes in ctx as ttl=<s>, after the caller's ctx and uv.
    #[test]
    fn remote_ctx_ttl_as_js() {
        assert_eq!(remote_ctx(None, None, Some(3600)).unwrap().as_deref(), Some("ttl=3600"));
        assert_eq!(remote_ctx(Some("oidc"), Some(Uv::Pin), Some(900)).unwrap().as_deref(), Some("oidc;uv=pin;ttl=900"));
        assert!(remote_ctx(None, None, Some(60)).is_ok() && remote_ctx(None, None, Some(43_200)).is_ok());
        for bad in [0, 59, 43_201] {
            assert_eq!(remote_ctx(None, None, Some(bad)).unwrap_err().code, "invalid_arg", "{bad}");
        }
        assert!(remote_ctx(Some(&"x".repeat(56)), None, Some(900)).is_ok(), "64 bytes");
        assert_eq!(remote_ctx(Some(&"x".repeat(57)), None, Some(900)).unwrap_err().code, "invalid_arg", "65 bytes");
    }

    #[test]
    fn truthy_as_js() {
        assert!(!truthy(&Value::Null) && !truthy(&json!(false)) && !truthy(&json!("")) && !truthy(&json!(0)));
        assert!(truthy(&json!(true)) && truthy(&json!("x")) && truthy(&json!(1)) && truthy(&json!({})));
    }

    // DEV-532: refused before anything is sent (nothing listens on port 9).
    #[tokio::test]
    async fn plain_http_password_login_refused() {
        let hem = Hem::new("http://127.0.0.1:9", HemOptions::default()).unwrap();
        let e = hem.authorize_password(Some("pw"), "keymgmt:list", AuthOptions::default()).await.unwrap_err();
        assert_eq!(e.code, "plain_http_login");
        let e = hem.authorize_password(None, "keymgmt:list", AuthOptions::default()).await.unwrap_err();
        assert_eq!(e.code, "plain_http_login");
        // Allowed: it gets as far as the network (no device there).
        let opts = HemOptions { allow_plain_http_login: true, ..Default::default() };
        let hem = Hem::new("http://127.0.0.1:9", opts).unwrap();
        let e = hem.authorize_password(Some("pw"), "keymgmt:list", AuthOptions::default()).await.unwrap_err();
        assert_eq!(e.code, "network");
    }

    #[tokio::test]
    async fn remote_checks_before_sending() {
        let hem = Hem::new("http://127.0.0.1:9", HemOptions::default()).unwrap();
        let long = RemoteOptions { note: Some("n".repeat(129)), ..Default::default() };
        assert_eq!(hem.authorize_remote("keymgmt:list", long).await.unwrap_err().code, "invalid_arg");
        let empty = RemoteOptions { note: Some(String::new()), ..Default::default() };
        assert_eq!(hem.authorize_remote("keymgmt:list", empty).await.unwrap_err().code, "invalid_arg");
        let ttl = RemoteOptions { ttl: Some(59), ..Default::default() };
        assert_eq!(hem.authorize_remote("keymgmt:list", ttl).await.unwrap_err().code, "invalid_arg");
    }
}

//! DEV-535: the SDK picks the token (hem-sdk-js `REQUIRED_SCOPES`, `#auto`).
//!
//! A token-protected method takes a [`Token`]: a token as before (`&str`,
//! `&String`), [`Token::Anonymous`] for none (`None` too, where the device
//! answers without one), or [`Token::Auto`] - the SDK uses any cached token
//! holding a scope the call accepts ([`required_scopes`]), otherwise obtains
//! one for the first of them: with the password remembered for this device
//! boot, else through [`HemOptions::authorize`](crate::HemOptions::authorize).
//! The machinery itself (the boot check, the 401 renewal) is in `hem.rs`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::auth::Scope;
use crate::error::Result;
use crate::hem::Hem;

/// The token a call goes with.
///
/// `&str` / `&String` convert to [`Token::Bearer`], `Option<&str>` to
/// `Bearer` or [`Token::Anonymous`] - so `None` keeps meaning "no token" as it
/// did (hem-sdk-js `null`), and [`Token::Auto`] is hem-sdk-js leaving the
/// token out (`undefined`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Token<'a> {
    /// The SDK picks one (DEV-535): a cached token holding any scope the call
    /// accepts, else one obtained for the first of them.
    #[default]
    Auto,
    /// No token, where the device allows it (a token-less search).
    Anonymous,
    /// This token, used as it is; a 401 on it is the caller's to handle.
    Bearer(&'a str),
}

impl<'a> From<&'a str> for Token<'a> {
    fn from(t: &'a str) -> Self { Token::Bearer(t) }
}
impl<'a> From<&'a String> for Token<'a> {
    fn from(t: &'a String) -> Self { Token::Bearer(t) }
}
impl<'a> From<Option<&'a str>> for Token<'a> {
    fn from(t: Option<&'a str>) -> Self { t.map_or(Token::Anonymous, Token::Bearer) }
}

/// What [`Authorize`] returns: the token, or why there is none.
pub type AuthorizeFuture<'a> = Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>>;

/// DEV-535: the caller's way to get a token for a scope (hem-sdk-js
/// constructor option `authorize`). Called when a method called with
/// [`Token::Auto`] finds no cached token for any scope it accepts, and no
/// password is remembered for this device boot - or the device refuses the
/// login challenge with 403 (after a boot its clock is not set until a
/// check-in, which is the application's to make: a broker call). A UI asks
/// the person here, for the password or the phone, and returns the token.
///
/// It gets the [`Hem`] it was given to, so it can log in there:
///
/// ```no_run
/// # fn ask_password() -> String { String::new() }
/// use hem_sdk::{AuthOptions, Authorize, Hem, HemOptions};
///
/// let authorize = Authorize::new(|hem: &Hem, scope| {
///     Box::pin(async move {
///         let password = ask_password();
///         hem.authorize_password(Some(&password), scope, AuthOptions::default()).await
///     })
/// });
/// let hem = Hem::new("https://my.ence.do", HemOptions { authorize: Some(authorize), ..Default::default() });
/// ```
#[derive(Clone)]
pub struct Authorize(Arc<AuthorizeFn>);

type AuthorizeFn = dyn for<'a> Fn(&'a Hem, Scope) -> AuthorizeFuture<'a> + Send + Sync;

impl Authorize {
    pub fn new<F>(f: F) -> Self
    where
        F: for<'a> Fn(&'a Hem, Scope) -> AuthorizeFuture<'a> + Send + Sync + 'static,
    {
        Self(Arc::new(f))
    }

    pub(crate) fn call<'a>(&self, hem: &'a Hem, scope: Scope) -> AuthorizeFuture<'a> {
        (self.0)(hem, scope)
    }
}

impl fmt::Debug for Authorize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Authorize(..)")
    }
}

/// `keymgmt:use:<kid>`, filled in with the key the call names.
const USE: &str = "keymgmt:use:<kid>";
const KEY_SEARCH: &[&str] = &["keymgmt:search", "keymgmt:list", "auth:ext:pair"];
const EXT_AUTH: &[&str] = &["system:config", "auth:ext:pair"];

/// The scopes the device accepts for each call (firmware API reference 1.3,
/// the scope column; hem-sdk-js `REQUIRED_SCOPES`), by the Rust method name.
/// Any cached token holding one of them serves the call; with none cached
/// the first is asked for.
const REQUIRED_SCOPES: &[(&str, &[&str])] = &[
    ("get_ext_auth_mac", EXT_AUTH),
    ("test_ext_auth", EXT_AUTH),
    ("create_key_pair", &["keymgmt:gen"]),
    ("update_key", &["keymgmt:upd"]),
    ("get_key_public_info", &["keymgmt:get", "keymgmt:gen", USE]),
    ("list_keys", &["keymgmt:list"]),
    ("list_keys_all", &["keymgmt:list"]),
    ("search_keys", KEY_SEARCH),
    ("search_keys_all", KEY_SEARCH),
    ("exdsa_sign", &[USE]),
    ("exdsa_verify", &[USE]),
    ("mldsa_sign", &[USE]),
    ("mldsa_verify", &[USE]),
];

/// The scopes a method accepts, the one asked for first (hem-sdk-js
/// `REQUIRED_SCOPES`). `kid` is the key the call names (`keymgmt:use:<kid>`),
/// ignored by calls that name none. `None` for a method that takes no token,
/// or takes any token (left to the caller).
pub fn required_scopes(method: &str, kid: &str) -> Option<Vec<Scope>> {
    let (_, scopes) = REQUIRED_SCOPES.iter().find(|(m, _)| *m == method)?;
    Some(
        scopes
            .iter()
            .map(|s| Scope::One(if *s == USE { format!("keymgmt:use:{kid}") } else { (*s).to_owned() }))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::{json, Value};

    use super::*;
    use crate::auth::jwt_parse;
    use crate::hem::AuthOptions;
    use crate::keys::SearchOptions;
    use crate::mock::Mock;

    const PW: &str = "correct horse";
    const KID: &str = "00112233445566778899aabbccddeeff";

    /// An `authorize` that logs in with the password and notes what it was asked for.
    fn asking(asked: &Arc<Mutex<Vec<Scope>>>, remember: bool) -> Option<Authorize> {
        let asked = asked.clone();
        Some(Authorize::new(move |hem, scope| {
            asked.lock().unwrap().push(scope.clone());
            Box::pin(async move {
                hem.authorize_password(Some(PW), scope, AuthOptions { remember, ..Default::default() }).await
            })
        }))
    }

    fn scopes(v: &[&str]) -> Vec<Scope> {
        v.iter().map(|s| Scope::from(*s)).collect()
    }

    #[test]
    fn required_scopes_name_one_or_more_scopes_a_kid_in_its_own() {
        for (method, _) in REQUIRED_SCOPES {
            let list = required_scopes(method, "K9").unwrap();
            assert!(!list.is_empty(), "{method}");
            for s in list.iter().flat_map(|s| s.values()) {
                let (domain, rest) = s.split_once(':').unwrap();
                assert!(["system", "keymgmt", "logger", "auth"].contains(&domain) && !rest.is_empty(), "{method}: {s}");
                assert!(!s.contains('<'), "{method}: {s}");
            }
        }
        assert_eq!(required_scopes("exdsa_sign", "K9").unwrap(), scopes(&["keymgmt:use:K9"]));
        assert_eq!(
            required_scopes("get_key_public_info", "K9").unwrap(),
            scopes(&["keymgmt:get", "keymgmt:gen", "keymgmt:use:K9"])
        );
        assert_eq!(required_scopes("get_version", ""), None);
    }

    #[tokio::test]
    async fn a_call_without_a_token_uses_any_cached_token_that_satisfies_it() {
        let mock = Mock::start().await;
        let hem = mock.hem(None);
        hem.authorize_password(Some(PW), "keymgmt:gen", AuthOptions::default()).await.unwrap();
        let posts = mock.auth_posts().len();
        let key = hem.get_key_public_info(Token::Auto, KID).await.unwrap(); // keymgmt:get, keymgmt:gen or use:<kid>
        assert_eq!(key.kid, KID);
        assert_eq!(mock.auth_posts().len(), posts, "the keymgmt:gen token served it");
        assert!(mock.log().last().unwrap().auth.as_deref().unwrap().starts_with("Bearer "));
    }

    #[tokio::test]
    async fn nothing_cached_the_first_scope_is_obtained_with_the_remembered_password() {
        let mock = Mock::start().await;
        let hem = mock.hem(None);
        hem.authorize_password(Some(PW), "keymgmt:list", AuthOptions::default()).await.unwrap();
        let posts = mock.auth_posts().len();
        hem.get_key_public_info(Token::Auto, KID).await.unwrap();
        assert_eq!(mock.auth_posts().len(), posts + 1);
        assert_eq!(mock.auth_posts().last().unwrap(), &json!("keymgmt:get"), "the first of the three");
    }

    #[tokio::test]
    async fn nothing_cached_nothing_remembered_authorize_is_asked_or_auth_password_required() {
        let mock = Mock::start().await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let hem = mock.hem(asking(&asked, false));
        hem.list_keys(Token::Auto, Default::default()).await.unwrap();
        assert_eq!(*asked.lock().unwrap(), scopes(&["keymgmt:list"]));
        hem.list_keys(Token::Auto, Default::default()).await.unwrap();
        assert_eq!(*asked.lock().unwrap(), scopes(&["keymgmt:list"]), "cached the second time");
        let e = mock.hem(None).list_keys(Token::Auto, Default::default()).await.unwrap_err();
        assert_eq!(e.code, "auth_password_required");
    }

    #[tokio::test]
    async fn a_token_passed_is_used_as_it_is_none_still_means_no_token() {
        let mock = Mock::start().await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let hem = mock.hem(asking(&asked, true));
        hem.list_keys("explicit-token", Default::default()).await.unwrap();
        assert_eq!(mock.log().last().unwrap().auth.as_deref(), Some("Bearer explicit-token"));
        hem.search_keys(None, b"ETSSSH", SearchOptions::default()).await.unwrap();
        assert_eq!(mock.log().last().unwrap().auth, None);
        // A token of another boot, passed: the caller's to renew.
        let old = mock.token_of_boot(0);
        assert_eq!(hem.list_keys(&old, Default::default()).await.unwrap_err().code, "http_401");
        assert!(asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn after_a_reboot_a_typed_password_gets_a_new_token_not_the_cached_one() {
        let mock = Mock::start().await;
        let hem = mock.hem(None);
        hem.authorize_password(Some(PW), "keymgmt:list", AuthOptions::default()).await.unwrap();
        mock.reboot();
        hem.age_boot_check(); // a real reboot takes longer than the 10 s check interval
        let posts = mock.auth_posts().len();
        let token = hem.authorize_password(Some(PW), "keymgmt:list", AuthOptions::default()).await.unwrap();
        assert_eq!(mock.auth_posts().len(), posts + 1, "a new token (2026-11-25, Manager sign-in after a reboot)");
        hem.list_keys(&token, Default::default()).await.unwrap();
    }

    #[tokio::test]
    async fn a_picked_token_refused_with_401_is_renewed_once_and_the_call_goes_through() {
        let mock = Mock::start().await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let hem = mock.hem(asking(&asked, true));
        hem.authorize_password(Some(PW), "keymgmt:list", AuthOptions::default()).await.unwrap();
        mock.reboot(); // behind the SDK's back, within the check interval
        hem.list_keys(Token::Auto, Default::default()).await.unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            scopes(&["keymgmt:list"]),
            "the remembered password was of the old boot: the callback was asked"
        );
    }

    #[tokio::test]
    async fn a_new_spk_in_a_login_challenge_drops_the_tokens_of_the_old_boot() {
        let mock = Mock::start().await;
        let hem = mock.hem(None);
        hem.authorize_password(Some(PW), "system:config", AuthOptions::default()).await.unwrap();
        mock.reboot();
        hem.authorize_password(Some(PW), "keymgmt:list", AuthOptions::default()).await.unwrap();
        assert_eq!(hem.cached_scopes(), vec![vec!["keymgmt:list".to_owned()]], "the system:config token is gone");
    }

    #[tokio::test]
    async fn before_a_cached_token_is_used_the_sdk_asks_for_the_spk_itself() {
        let mock = Mock::start().await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let hem = mock.hem(asking(&asked, true));
        hem.authorize_password(Some(PW), "keymgmt:list", AuthOptions::default()).await.unwrap();
        mock.reboot();
        hem.age_boot_check();
        let mark = mock.log().len();
        hem.list_keys(Token::Auto, Default::default()).await.unwrap();
        let after = &mock.log()[mark..];
        assert_eq!(format!("{} {}", after[0].method, after[0].path), "GET /api/auth/token", "the challenge first");
        let boot = mock.boot();
        let stale = |a: &Option<String>| {
            a.as_deref()
                .and_then(|a| jwt_parse(a.trim_start_matches("Bearer ")))
                .is_some_and(|p| p.get("boot").and_then(Value::as_u64) != Some(boot))
        };
        assert!(!after.iter().any(|e| stale(&e.auth)), "no token of the old boot sent");
        assert_eq!(*asked.lock().unwrap(), scopes(&["keymgmt:list"]), "the remembered password was of the old boot");
    }

    #[tokio::test]
    async fn a_challenge_refused_with_403_hands_the_token_over_to_authorize() {
        let mock = Mock::start().await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (asked2, state) = (asked.clone(), mock.state.clone());
        let hem = mock.hem(Some(Authorize::new(move |hem, scope| {
            asked2.lock().unwrap().push(scope.clone());
            state.lock().unwrap().clock_unset = false; // as a check-in does
            Box::pin(async move { hem.authorize_password(Some(PW), scope, AuthOptions::default()).await })
        })));
        hem.authorize_password(Some(PW), "keymgmt:list", AuthOptions::default()).await.unwrap(); // remembered
        mock.state.lock().unwrap().clock_unset = true;
        hem.list_keys(Token::Auto, Default::default()).await.unwrap(); // cached: no challenge needed
        hem.get_key_public_info(Token::Auto, KID).await.unwrap(); // a new token: the challenge gets 403
        assert_eq!(*asked.lock().unwrap(), scopes(&["keymgmt:get"]));
    }
}

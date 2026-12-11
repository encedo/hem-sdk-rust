//! Mobile authenticators (hem-sdk-js "Mobile authenticators"): the MAC the
//! broker takes for a paired phone, and the connection test. Pairing,
//! listing and unpairing (`registerExtAuth`, `listExtAuth`, `deleteExtAuth`,
//! `hasExtAuth`) are not ported yet.

use reqwest::Method;
use serde_json::{json, Value};

use crate::error::{HemError, Result};
use crate::hem::{truthy, Hem};
use crate::tokens::Token;

/// What [`Hem::test_ext_auth`] sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtAuthTest {
    /// The eight digits the phone should show.
    pub code: String,
    /// The broker handed the push over to FCM.
    pub sent: bool,
}

/// hem-sdk-js `testExtAuth`: eight random digits, `u32 % 10^8`, zero-padded.
fn random_code() -> String {
    let mut b = [0u8; 4];
    getrandom::getrandom(&mut b).expect("the OS random number generator");
    format!("{:08}", u32::from_le_bytes(b) % 100_000_000)
}

impl Hem {
    /// The MAC with which the broker lets this device manage its paired
    /// phones: `{ nonce, mac, eid, epk }`, what `Broker::subscribers_test`
    /// takes. Fetches the device `eid`, opens a broker session for an
    /// ephemeral key, then `POST /api/auth/ext/mac { epk }`.
    ///
    /// Required scope: `system:config` (or `auth:ext:pair`)
    pub async fn get_ext_auth_mac<'a>(&self, token: impl Into<Token<'a>>) -> Result<Value> {
        let token = self.auto(token.into(), "get_ext_auth_mac", "").await?;
        let config = self.req(Method::GET, "/api/system/config", None, token.as_deref()).await?;
        let eid = config
            .get("eid")
            .and_then(Value::as_str)
            .filter(|e| !e.is_empty())
            .ok_or_else(|| HemError::new("ext_register_error", "No eid in device config"))?;
        let session = self.broker().session(Some(eid)).await?;
        let epk = session
            .get("epk")
            .filter(|v| truthy(v))
            .ok_or_else(|| HemError::new("broker_error", "No epk from broker"))?
            .clone();
        let mac = self.req(Method::POST, "/api/auth/ext/mac", Some(&json!({ "epk": epk })), token.as_deref()).await?;
        let Value::Object(mut mac) = mac else {
            return Err(HemError::new("bad_response", "auth/ext/mac answer is not an object"));
        };
        mac.insert("epk".into(), epk);
        Ok(Value::Object(mac))
    }

    /// A connection test: the broker pushes eight digits to one paired phone
    /// and the authenticator app shows them, so a person can compare the two
    /// screens. Nothing is asked of the phone and nothing changes. One test a
    /// minute per phone.
    ///
    /// `pid`: the authenticator id (from the broker's subscriber list, or the
    /// keychain entry whose description is `EXTAID` + pid). `code`: eight
    /// digits, drawn at random when `None`; anything else is `bad_input`.
    /// The broker answers `http_409` when FCM no longer knows the phone (pair
    /// it again), `http_429` for a second test within a minute, `http_502`
    /// when FCM failed.
    ///
    /// Required scope: `system:config` (or `auth:ext:pair`)
    pub async fn test_ext_auth<'a>(
        &self,
        token: impl Into<Token<'a>>,
        pid: &str,
        code: Option<&str>,
    ) -> Result<ExtAuthTest> {
        let code = code.map_or_else(random_code, str::to_owned);
        if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HemError::new("bad_input", "The test code is eight digits"));
        }
        let token = self.auto(token.into(), "test_ext_auth", "").await?;
        let mut mac = self.get_ext_auth_mac(token.as_deref()).await?;
        if let Value::Object(m) = &mut mac {
            m.insert("pid".into(), json!(pid));
            m.insert("code".into(), json!(code));
        }
        let r = self.broker().subscribers_test(&mac).await?;
        Ok(ExtAuthTest { sent: r.get("sent").is_some_and(truthy), code })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hem::AuthOptions;
    use crate::mock::Mock;

    #[test]
    fn random_codes_are_eight_digits() {
        for _ in 0..100 {
            let c = random_code();
            assert!(c.len() == 8 && c.bytes().all(|b| b.is_ascii_digit()), "{c}");
        }
    }

    #[tokio::test]
    async fn test_ext_auth_eight_digits_through_the_broker_with_the_mac() {
        let mock = Mock::start().await;
        let hem = mock.hem(None);
        let token = hem.authorize_password(Some("correct horse"), "system:config", AuthOptions::default()).await.unwrap();
        let r = hem.test_ext_auth(&token, "PID9", None).await.unwrap();
        assert!(r.sent && r.code.len() == 8 && r.code.bytes().all(|b| b.is_ascii_digit()));
        let sent = mock.log().into_iter().rfind(|e| e.path == "/brk/notify/subscribers/test").unwrap().body;
        let eid = mock.state.lock().unwrap().eid.clone();
        assert_eq!((&sent["pid"], &sent["code"], &sent["epk"]), (&json!("PID9"), &json!(r.code), &json!(format!("EPK-{eid}"))));
        assert_eq!((&sent["nonce"], &sent["mac"]), (&json!("NONCE"), &json!("MAC")));
        let fixed = hem.test_ext_auth(&token, "PID9", Some("00001234")).await.unwrap();
        assert_eq!(fixed, ExtAuthTest { code: "00001234".into(), sent: true });
        assert_eq!(hem.test_ext_auth(&token, "PID9", Some("1234")).await.unwrap_err().code, "bad_input");
        assert_eq!(hem.test_ext_auth(&token, "GONE", None).await.unwrap_err().code, "http_409");
        // DEV-535: without a token the cached system:config one serves it.
        assert!(hem.test_ext_auth(Token::Auto, "PID9", None).await.unwrap().sent);
    }
}

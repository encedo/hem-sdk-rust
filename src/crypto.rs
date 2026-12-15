//! Cryptography (hem-sdk-js "Cryptography"). Every /api/crypto/* call needs a
//! token with `keymgmt:use:<KID>` for the key it names. Data in and out is
//! bytes; `msg` is at most 2048 bytes. ML-DSA (FIPS 204) is here too.

use reqwest::Method;
use serde_json::{json, Map, Value};

use crate::auth::{from_b64, to_b64};
use crate::error::{HemError, Result};
use crate::hem::Hem;
use crate::limits::{CRYPTO_MSG, SIG_CTX};
use crate::tokens::Token;

/// Options for [`Hem::exdsa_sign`].
#[derive(Clone, Debug)]
pub struct SignOptions {
    /// `SHA256WithECDSA`, `SHA384WithECDSA`, `SHA512WithECDSA`, `ECDSA`
    /// (prehashed), `Ed25519`, `Ed25519ph`, `Ed25519ctx`, `Ed448`, `Ed448ph`,
    /// fitting the key's curve.
    pub alg: String,
    /// RFC 8032 context, 1..255 bytes; required for `Ed25519ctx`.
    pub ctx: Option<Vec<u8>>,
    /// Deterministic ECDSA (RFC 6979). Ignored for EdDSA.
    pub det: bool,
}

impl Default for SignOptions {
    fn default() -> Self {
        Self { alg: "Ed25519".into(), ctx: None, det: false }
    }
}

/// Options for [`Hem::exdsa_verify`].
#[derive(Clone, Debug)]
pub struct VerifyOptions {
    /// As [`SignOptions::alg`].
    pub alg: String,
    /// As signed.
    pub ctx: Option<Vec<u8>>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self { alg: "Ed25519".into(), ctx: None }
    }
}

/// Options for [`Hem::mldsa_sign`] and [`Hem::mldsa_verify`].
#[derive(Clone, Debug, Default)]
pub struct MldsaOptions {
    /// FIPS 204 context, 1..255 bytes (none: the empty context). Not with
    /// `ML-DSA-mu`.
    pub ctx: Option<Vec<u8>>,
    /// `ML-DSA` (the device's default when none: pure, `data` is the
    /// message), `HashML-DSA-SHA256` / `-SHA384` / `-SHA512` (`data` is the
    /// digest the caller made, 32 / 48 / 64 B) or `ML-DSA-mu` (`data` is the
    /// 64-byte mu the caller computed; for messages over 2 KB).
    pub mode: Option<String>,
}

fn mldsa_body(op: &str, kid: &str, data: &[u8], opts: &MldsaOptions) -> Result<Map<String, Value>> {
    check_msg_size(op, data)?;
    let mut body = Map::new();
    body.insert("kid".into(), json!(kid));
    body.insert("msg".into(), json!(to_b64(data)));
    if let Some(c) = &opts.ctx {
        body.insert("ctx".into(), json!(sig_ctx(op, c)?));
    }
    if let Some(m) = &opts.mode {
        body.insert("mode".into(), json!(m));
    }
    Ok(body)
}

fn check_msg_size(op: &str, data: &[u8]) -> Result<()> {
    if data.len() > CRYPTO_MSG {
        return Err(HemError::invalid_arg(format!(
            "{op}: message is {} bytes, max {CRYPTO_MSG}",
            data.len()
        )));
    }
    Ok(())
}

fn sig_ctx(op: &str, ctx: &[u8]) -> Result<String> {
    if ctx.is_empty() || ctx.len() > SIG_CTX {
        return Err(HemError::invalid_arg(format!(
            "{op}: ctx is {} bytes, must be 1..{SIG_CTX}",
            ctx.len()
        )));
    }
    Ok(to_b64(ctx))
}

impl Hem {
    /// Sign with an ECDSA (NIST, secp256k1) or EdDSA (Ed25519, Ed448) key in
    /// the HEM. ECDSA comes back as raw `r || s` (64 / 96 / 132 bytes),
    /// Ed25519 64 bytes, Ed448 114 bytes.
    ///
    /// `data`: the message, 1..2048 bytes; for `ECDSA` the digest (20..64 B).
    ///
    /// Required scope: `keymgmt:use:<KID>`
    pub async fn exdsa_sign<'a>(
        &self,
        token: impl Into<Token<'a>>,
        kid: &str,
        data: &[u8],
        opts: SignOptions,
    ) -> Result<Vec<u8>> {
        check_msg_size("exdsa_sign", data)?;
        let mut body = Map::new();
        body.insert("kid".into(), json!(kid));
        body.insert("alg".into(), json!(opts.alg));
        body.insert("msg".into(), json!(to_b64(data)));
        if let Some(c) = &opts.ctx {
            body.insert("ctx".into(), json!(sig_ctx("exdsa_sign", c)?));
        }
        if opts.det {
            body.insert("det".into(), json!(true));
        }
        let token = self.auto(token.into(), "exdsa_sign", kid).await?;
        let v = self.req(Method::POST, "/api/crypto/exdsa/sign", Some(&Value::Object(body)), token.as_deref()).await?;
        match v.get("sign").and_then(Value::as_str) {
            Some(s) if !s.is_empty() => from_b64(s),
            _ => Err(HemError::new("sign_error", "No sign in exdsa/sign response")),
        }
    }

    /// Verify an EdDSA / ECDSA signature with a key in the HEM (a key pair or
    /// an imported public key). The device answers 200 for every well-formed
    /// request and puts the verdict in the body: this returns that verdict.
    /// Any other status (unknown key, wrong curve for `alg`, bad length) is an error.
    ///
    /// `sig`: ECDSA `r || s` (exactly twice the curve size), EdDSA raw.
    ///
    /// Required scope: `keymgmt:use:<KID>`
    pub async fn exdsa_verify<'a>(
        &self,
        token: impl Into<Token<'a>>,
        kid: &str,
        data: &[u8],
        sig: &[u8],
        opts: VerifyOptions,
    ) -> Result<bool> {
        check_msg_size("exdsa_verify", data)?;
        let mut body = Map::new();
        body.insert("kid".into(), json!(kid));
        body.insert("alg".into(), json!(opts.alg));
        body.insert("msg".into(), json!(to_b64(data)));
        body.insert("sign".into(), json!(to_b64(sig)));
        if let Some(c) = &opts.ctx {
            body.insert("ctx".into(), json!(sig_ctx("exdsa_verify", c)?));
        }
        let token = self.auto(token.into(), "exdsa_verify", kid).await?;
        let v =
            self.req(Method::POST, "/api/crypto/exdsa/verify", Some(&Value::Object(body)), token.as_deref()).await?;
        Ok(v.get("verified") == Some(&Value::Bool(true)))
    }
}

impl Hem {
    /// ML-DSA signature (FIPS 204) with a key made in the HEM: 2420 / 3309 /
    /// 4627 bytes for ML-DSA-44 / 65 / 87. The device's signing engine is
    /// serialised; a call may wait up to 30 s for it.
    ///
    /// `data`: the message, digest or mu, per [`MldsaOptions::mode`]; 1..2048 bytes.
    ///
    /// Required scope: `keymgmt:use:<KID>`
    pub async fn mldsa_sign<'a>(
        &self,
        token: impl Into<Token<'a>>,
        kid: &str,
        data: &[u8],
        opts: MldsaOptions,
    ) -> Result<Vec<u8>> {
        let body = mldsa_body("mldsa_sign", kid, data, &opts)?;
        let token = self.auto(token.into(), "mldsa_sign", kid).await?;
        let v =
            self.req(Method::POST, "/api/crypto/pqc/mldsa/sign", Some(&Value::Object(body)), token.as_deref()).await?;
        match v.get("sign").and_then(Value::as_str) {
            Some(s) if !s.is_empty() => from_b64(s),
            _ => Err(HemError::new("pqc_error", "No sign in mldsa/sign response")),
        }
    }

    /// ML-DSA verification on the HEM, with a key pair or an imported public
    /// key. Returns the device's verdict (false also for a signature of the
    /// wrong size); any status other than 200 is an error.
    ///
    /// Required scope: `keymgmt:use:<KID>`
    pub async fn mldsa_verify<'a>(
        &self,
        token: impl Into<Token<'a>>,
        kid: &str,
        data: &[u8],
        sig: &[u8],
        opts: MldsaOptions,
    ) -> Result<bool> {
        let mut body = mldsa_body("mldsa_verify", kid, data, &opts)?;
        body.insert("sign".into(), json!(to_b64(sig)));
        let token = self.auto(token.into(), "mldsa_verify", kid).await?;
        let v =
            self.req(Method::POST, "/api/crypto/pqc/mldsa/verify", Some(&Value::Object(body)), token.as_deref()).await?;
        Ok(v.get("verified") == Some(&Value::Bool(true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hem::HemOptions;

    // Nothing listens on port 9: a request that got through would fail as `network`.
    fn offline() -> Hem {
        Hem::new("http://127.0.0.1:9", HemOptions::default()).unwrap()
    }

    #[tokio::test]
    async fn sign_refuses_a_long_message_before_sending() {
        let e = offline()
            .exdsa_sign("t", "k", &[0u8; CRYPTO_MSG + 1], SignOptions::default())
            .await
            .unwrap_err();
        assert_eq!(e.code, "invalid_arg");
    }

    #[tokio::test]
    async fn mldsa_refuses_a_long_message_or_a_bad_ctx_before_sending() {
        let e = offline().mldsa_sign("t", "k", &[0u8; CRYPTO_MSG + 1], MldsaOptions::default()).await.unwrap_err();
        assert_eq!(e.code, "invalid_arg");
        for ctx in [vec![], vec![0u8; SIG_CTX + 1]] {
            let opts = MldsaOptions { ctx: Some(ctx), ..Default::default() };
            let e = offline().mldsa_verify("t", "k", b"m", &[0u8; 4], opts).await.unwrap_err();
            assert_eq!(e.code, "invalid_arg");
        }
    }

    #[test]
    fn mldsa_body_carries_ctx_and_mode_only_when_given() {
        let b = mldsa_body("mldsa_sign", "k", b"m", &MldsaOptions::default()).unwrap();
        assert_eq!(Value::Object(b), json!({"kid": "k", "msg": "bQ=="}));
        let opts = MldsaOptions { ctx: Some(b"c".to_vec()), mode: Some("ML-DSA".into()) };
        let b = mldsa_body("mldsa_sign", "k", b"m", &opts).unwrap();
        assert_eq!(Value::Object(b), json!({"kid": "k", "msg": "bQ==", "ctx": "Yw==", "mode": "ML-DSA"}));
    }

    #[tokio::test]
    async fn sign_refuses_an_empty_or_long_ctx() {
        for ctx in [vec![], vec![0u8; SIG_CTX + 1]] {
            let opts = SignOptions { ctx: Some(ctx), ..Default::default() };
            let e = offline().exdsa_sign("t", "k", b"m", opts).await.unwrap_err();
            assert_eq!(e.code, "invalid_arg");
        }
    }
}

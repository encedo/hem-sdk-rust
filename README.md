# hem-sdk-rust

Rust client for the [Encedo HEM](https://encedo.com) hardware key vault,
firmware 1.3 and later. The Rust counterpart of
[hem-sdk-js](https://github.com/encedo/hem-sdk-js): same flows, same error
codes, same wire format. Private keys never leave the device.

Status: early (0.1 in progress). See [docs/DESIGN.md](docs/DESIGN.md) for the
design and the roadmap.

```rust
use hem_sdk::{AuthOptions, Hem, HemOptions, Token};

let hem = Hem::new("https://my.ence.do", HemOptions::default())?;
println!("{}", hem.get_version(None).await?);
let token = hem
    .authorize_password(Some("password"), "keymgmt:list", AuthOptions::default())
    .await?;
let page = hem.list_keys(&token, Default::default()).await?;     // a token passed
let page = hem.list_keys(Token::Auto, Default::default()).await?; // the SDK picks it (DEV-535)
```

## Without tokens: the SDK picks them (DEV-535)

A token-protected method takes a `Token`: a token as before (`&str`,
`&String`), `None` / `Token::Anonymous` for none (a token-less search), or
`Token::Auto`. With `Token::Auto` the SDK uses any cached token holding a
scope the call accepts (`required_scopes`), otherwise a new one for the first
of them - with the password remembered for this device boot, or the
`HemOptions::authorize` callback (where a UI asks for the password or the
phone; it is also called when the device refuses the login challenge with 403,
before its clock is set by a check-in). Without either:
`auth_password_required`.

```rust
use hem_sdk::{AuthOptions, Authorize, Hem, HemOptions, Token};

let authorize = Authorize::new(|hem: &Hem, scope| {
    Box::pin(async move {
        let password = ask_password(&scope);                // or: hem.authorize_remote(scope, ..)
        hem.authorize_password(Some(&password), scope, AuthOptions::default()).await
    })
});
let hem = Hem::new("https://my.ence.do", HemOptions { authorize: Some(authorize), ..Default::default() })?;
let sig = hem.exdsa_sign(Token::Auto, kid, data, Default::default()).await?; // keymgmt:use:<kid>
```

Tokens of a previous device boot are dropped: before a cached token is used
(at most every 10 s) the SDK reads the `spk` of a login challenge
(`GET /api/auth/token`, no token) - the device makes a new one at every
power-up. A token the SDK picked that the device refuses with 401 is replaced
once. Upgrading from an earlier commit: [MIGRATION.md](MIGRATION.md).

## Build

```bash
cargo build
cargo test
```

Needs a C compiler for `ring` (rustls). On Windows with the GNU toolchain put
MinGW-w64 (`gcc`, `dlltool`) on PATH.

## Licence

MIT, see [LICENSE](LICENSE).

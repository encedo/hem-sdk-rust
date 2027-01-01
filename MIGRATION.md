# Upgrading the SDK

What a consumer (hem-ssh-agent takes this repo as a submodule) has to change,
newest first. hem-sdk-js keeps the same file for the same purpose.

## update_key (2027-01-01, hem-sdk-js updateKey)

Nothing breaks.

- `Hem::update_key(token, kid, UpdateOptions { label, descr })`: a key's new
  label, description, or both (`POST /api/keymgmt/update`, `keymgmt:upd`). A
  field left `None` is kept; an empty `descr` removes the description; with
  neither, `invalid_arg`.
- What to do: nothing.

## test_ext_auth (2026-12-11, hem-sdk-js 51eaaaa)

Nothing breaks.

- `Hem::test_ext_auth(token, pid, code)`: the broker pushes eight digits
  (random when `code` is `None`) to one paired phone, which shows them -
  `POST /notify/subscribers/test` (`Broker::subscribers_test`) with the MAC of
  `Hem::get_ext_auth_mac` (new too), as the list / delete calls of hem-sdk-js.
  `http_409`: pair the phone again; `bad_input`: the code is not eight digits.
- What to do: nothing.

## authorize_remote ttl (2026-12-11, hem-sdk-js fa98b12)

Nothing breaks unless `RemoteOptions` is built without `..Default::default()`.

- `RemoteOptions::ttl: Option<u32>`: how long the token should live,
  60..43200 s (else `invalid_arg`), sent as `ttl=<s>` in `ctx` after the
  caller's `ctx` and `uv` - bound into the request, and back in the token. The
  authenticator starts its period choice there (15 min without it); the person
  may choose another. The 64-byte `ctx` limit counts it.
- What to do: nothing; set `ttl` to offer a period.

## The SDK picks the token (2026-12-11, DEV-535)

Breaking at compile time in one case; the behaviour of a token passed is
unchanged.

- Every token-protected method (`create_key_pair`, `get_key_public_info`,
  `list_keys(_all)`, `search_keys(_all)`, `exdsa_sign`, `exdsa_verify`) takes
  `token: impl Into<Token<'a>>` instead of `&str` / `Option<&str>`. `&str`,
  `&String`, `Option<&str>` and `None` still compile and mean what they did
  (`None`: no token, a token-less search).
- **`Some(&s)` with `s: String`** (an `Option<&String>`) no longer compiles in
  `search_keys` / `search_keys_all`: write `&s` (or `Some(s.as_str())`).
- New: `Token::Auto` - the SDK uses any cached token holding a scope the call
  accepts (`required_scopes`), otherwise obtains one for the first: with the
  password remembered for this device boot, or `HemOptions::authorize`
  (`Authorize::new(|hem, scope| Box::pin(async move { .. }))`), which is
  also called when the device refuses the login challenge with 403 (no clock
  after a boot until a check-in - the application's to make, a broker call).
  Without either: `auth_password_required`.
- Tokens of a previous device boot are dropped: a new `spk` in a login
  challenge (`GET /api/auth/token`, which the SDK asks itself at most every
  10 s before handing out a cached token) is a new boot - also for
  `authorize_password` with a password typed, which used to return the cached
  token of the old boot (401 on the next call).
- A token the SDK picked that the device refuses with 401 is dropped and the
  request sent once more with a new one. A token passed is the caller's to
  renew, as before.
- `authorize_password(None, ..)` without a remembered password (or with one
  past `key_cache_ttl`) fails with `auth_password_required` before any request
  (it asked for a challenge first).
- `HemOptions` has a new field, `authorize`: a struct literal without
  `..Default::default()` needs it.
- What to do: replace `Some(&string)` token arguments; nothing else. To stop
  naming scopes, pass `Token::Auto` and give `HemOptions::authorize`.

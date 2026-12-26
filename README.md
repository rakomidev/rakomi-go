# rakomi-go

Go client for [Rakomi](https://rakomi.com): sign users in with the authorization code flow and PKCE, exchange and
refresh tokens, revoke them, build the logout URL, and verify access tokens in your API. It uses the standard library
only.

```sh
go get github.com/rakomidev/rakomi-go
```

```go
client, err := rakomi.New(rakomi.Config{
	Issuer:       os.Getenv("RAKOMI_ISSUER"), // e.g. https://api.rakomi.com/t/tn_…
	ClientID:     os.Getenv("RAKOMI_CLIENT_ID"),
	ClientSecret: os.Getenv("RAKOMI_CLIENT_SECRET"), // leave out for a public client
})

// 1. Sign-in: redirect the browser to request.URL, keep the other three values on the server side.
request, err := client.BuildAuthorizationRequest(ctx, rakomi.AuthorizationParams{
	RedirectURI: "https://app.example.com/callback",
})

// 2. Callback: check it, then exchange the code.
code, err := client.ValidateCallback(ctx, r.URL.Query(), storedState)
tokens, err := client.ExchangeCode(ctx, rakomi.CodeExchange{
	Code:         code,
	CodeVerifier: storedCodeVerifier,
	Nonce:        storedNonce,
	RedirectURI:  "https://app.example.com/callback",
})
fmt.Println(tokens.IDTokenClaims["sub"]) // the user

// In your API: let a request through only with a valid access token.
protect, err := client.RequireAccessToken(rakomi.AccessTokenChecks{Audience: "https://api.example.com"})
http.Handle("/me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	token, _ := rakomi.AccessTokenFromContext(r.Context())
	fmt.Fprintln(w, token.UserID, token.ClientID)
})))
```

Check every `err`; the package examples show whole handlers.

`Issuer` is the issuer of the environment whose tokens you accept, exactly as its tokens carry it in `iss`.
There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi platform, not of your
tenant, and its keys never verify your tokens.

Build one `Client` per issuer and OAuth client and share it: it is safe for concurrent use.

| `Config` | Default | |
|---|---|---|
| `Issuer` | none | Required. |
| `ClientID` | none | Needed by every operation except `Discover`, `VerifyAccessToken` and `RequireAccessToken`. |
| `ClientSecret` | none | A confidential client. Without it the client is public and sends `client_id` in the body. |
| `AuthMethod` | `ClientSecretBasic` | Or `ClientSecretPost`. Both need a secret. |
| `Timeout` | 10 s | The time one token or revocation request, one discovery or one later read of the keys may take in all. A refresh request takes at most 6 seconds. |
| `HTTPClient` | built-in | Your own `*http.Client`, for example for a proxy or a private certificate authority. The client works on a copy that follows no redirect. See below when its `Transport` is not an `*http.Transport`. |
| `Clock` | `time.Now` | The source of the current time. |
| `ClockTolerance` | 30 s | The clock skew accepted on `exp`, `nbf` and `iat`: none when negative, at most 120 seconds. |
| `Logger` | `slog.Default()` | Gets warnings, without tokens, codes or secrets. |

A `Transport` that is not an `*http.Transport` (one that adds tracing, for example) must verify TLS certificates, must
not send a request again on its own, must obey the request's context, and must return an error that wraps
`rakomi.ErrNotSent` for a request that was certainly not sent. The client cannot see into it: any other error of it
counts as a lost answer.

## Sign-in

- `BuildAuthorizationRequest` returns `URL`, `State`, `Nonce` and `CodeVerifier`: 32 random bytes each from the
  operating system; the challenge is always S256. `Extra` may set `prompt`, `login_hint`, `resource`, `ui_locales`,
  `max_age` and `acr_values`, nothing else.
- `ValidateCallback` compares `state` in constant time, then `iss`: when the issuer advertises RFC 9207, a callback
  without `iss` is refused; an `iss` that is present is always compared (`oauth/issuer_mismatch`). A repeated `code`,
  `state` or `iss` is refused (`oauth/invalid_request`). An `error` parameter is an error with the code
  `oauth/<error>`, for example `oauth/access_denied`.
- `ExchangeCode` verifies the ID token of the answer: its signature with the issuer's keys, `iss`, `aud` (your
  client id; a list must contain it and `azp` must be it), `exp`, `iat` and the nonce you stored. `IDTokenClaims` is
  nil when the answer has no ID token (a scope without `openid`).
- When a token answer cannot be used, or its ID token fails verification, the client revokes the tokens that answer
  carried before it returns the error (RFC 7009), so the session it started does not outlive the error. A failed
  revocation is logged, without the token.
- Once the request is sent, the end of `ctx` no longer stops `ExchangeCode`: when the browser goes away, you still get
  the tokens of the session the server has started, and can store or revoke them.

## Refresh tokens

```go
tokens, err := client.RefreshToken(ctx, stored, "")
if err != nil { /* see below */ }
save(tokens.RefreshToken) // first; then use tokens.AccessToken
```

Rakomi rotates the refresh token on every use. **Store the new refresh token before you use the new access
token**; the old one is spent.

- Concurrent calls with the same token on one client send one request and all get its result, also when their scopes
  differ: the first one's scope is asked for. Processes share nothing: when several refresh the same stored token,
  lock it.
- `ctx` stops the call only before it starts, because a refresh given up on the way would lose the new refresh token.
  Store the result with a context that does not end with the request (`context.WithoutCancel`).
- When the answer is lost (no response, or a 5xx other than 503 and 521 to 523, arriving within 8 seconds), the
  request is sent once more at once; the server hands a rotation whose answer was lost to an identical retry. If
  that retry does not settle it, the code is `auth/refresh_outcome_unknown`: end the session and sign the user in
  again. Never present that refresh token again.
- A 503, 521 to 523, 429 or 408 is `oauth/temporarily_unavailable` with `RetryAfter`. The token was not used; try
  again later.
- `oauth/network_error` means the request was never sent (the issuer's name was not found, or no connection could be
  made): the refresh token is still good. Keep the session and try again later. The same holds for every `discovery/`
  error: the token endpoint was not known, so nothing was sent.
- `oauth/invalid_token_response`, a `token/` or a `jwks/` error means the answer could not be used: the old refresh
  token is spent and the new one was given up. Sign the user in again.
- `oauth/invalid_grant` means the refresh token is no longer valid: sign the user in again.

## Revoke and sign out

`RevokeToken(ctx, token, rakomi.RefreshTokenHint)` revokes a token (RFC 7009); it succeeds for an unknown token too.
`BuildEndSessionURL` returns the logout URL (OpenID Connect RP-Initiated Logout) and a new state, which you compare with
the one returned to `post_logout_redirect_uri`. It does not request the logout URL.

## Verify access tokens in your API

`VerifyAccessToken(ctx, token, checks)` verifies one token. `RequireAccessToken(checks)` is the same as middleware: it
reads the `Authorization: Bearer` header, answers 401 without a valid token, 400 to a malformed header and 503 while the
issuer's keys cannot be read, and hands the token to your handler with `AccessTokenFromContext`.

- `Audience`: the resource your API is known as; `aud` must be exactly that string.
- Without `Audience`, `aud` must be the Rakomi platform audience and `RequiredTenantID` is mandatory.
- `RequiredClientID` also pins the client the token was issued to: its `client_id` claim (RFC 9068 section 2.2),
  else `azp`. Two different ones are refused.

`UserID` is empty for a machine-to-machine token (`IsM2M`), whose `sub` names the client. `IsAnonymous` is true
for a guest, who has no `email` until the account is claimed.

Verification accepts only RS256, PS256 and ES256 (never `none` or `HS*`). The key is chosen by `kid` from the
issuer's own key set only, and the algorithm is the key's: a header naming another one is refused, and so is a header
with `crit`. An RSA key needs at least 2048 bits and an odd exponent of at least 65537. It checks `typ` (`at+jwt`),
`iss` exactly, `aud`, `exp`, `nbf`, `iat` (at most 3660 seconds old), the required claims, `rkm_env` and the issuer's
`revocation_epoch`. Tokens bound to a DPoP key (`cnf.jkt`) are refused.

## Caching, and an issuer that does not answer

- The discovery document is kept for 5 minutes. Sign-in, refresh, revocation and logout need it: when it is older and
  cannot be read again, they fail.
- The key set is read again every 5 minutes, for one call while the others use the keys kept, and at most once per
  30 seconds for an unknown `kid` (`jwks/no_matching_key`, or `jwks/fetch_failed` while the last read is a failed
  one). While the issuer does not answer, verification goes on with the keys kept until their `max-age` has
  passed (at least 5 seconds, at most 1 hour), with a warning in the log; then it fails. In that time a new
  `revocation_epoch` cannot arrive, so tokens it revokes are still accepted until then.
- When a document that is needed cannot be read, every call that waited for it gets that one failure, and so does
  every call in the next 5 seconds; then the issuer is asked again.

## Errors

Every failure is a `*rakomi.Error` (`errors.As`). Its `Code` is stable and is what your code compares;
`rakomi.ErrorCode(err)` returns it, and there is a constant for each code this package reports itself:

| Namespace | Codes |
|---|---|
| `config/` | `missing_issuer`, `invalid_issuer`, `missing_client_id`, `invalid_option`, `missing_pin`, `missing_nonce`, `unsupported_operation` |
| `discovery/` | `failed`, `issuer_mismatch`, `timeout`, `too_large`, `invalid_document` |
| `state/` | `mismatch` |
| `oauth/` | the error as the server sent it (an unknown one as `server_error`), `issuer_mismatch`, `invalid_token_response`, `network_error`, `temporarily_unavailable` |
| `auth/` | `refresh_outcome_unknown`, `environment_mismatch` |
| `token/` | `malformed`, `invalid_algorithm`, `invalid_signature`, `invalid_issuer`, `invalid_audience`, `invalid_type`, `expired`, `not_yet_valid`, `missing_claims`, `revoked`, `tenant_mismatch`, `client_mismatch`, `client_id_conflict`, `invalid_nonce`, `invalid_dpop_proof` |
| `jwks/` | `fetch_failed`, `no_matching_key` |

When the server answered, the error also has `Status`, `OAuthError`, `OAuthErrorDescription`, `RequestID` and
`RetryAfter`. Messages never contain the client secret, a code, a PKCE verifier or a token, and printing a `Config`,
`Tokens` or another value of this package shows none either.

## Discovery

`Discover` reads the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
`https://host/.well-known/oauth-authorization-server/t/tn_…` for the issuer `https://host/t/tn_…`) and, when
that cannot be fetched or read, its OpenID Connect configuration
(`https://host/t/tn_…/.well-known/openid-configuration`), then the key set it names. The document's `issuer` must be
exactly the one configured, character for character. Its endpoints must be `https` URLs, and all but the two the browser
is sent to must be on the issuer's origin. A document is read up to 1 MiB, and no redirect is followed. Plain `http` is
accepted only for `localhost`, `127.0.0.1` and `[::1]`, for local development.

## Status

Version 0.1. The API may change between `0.x` minor versions. It needs Go 1.26 or newer.

## License

MIT, see [LICENSE](LICENSE).

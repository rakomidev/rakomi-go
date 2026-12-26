# Changelog

## 0.1.0

The first release: the full sign-in flow for a Go server, with the standard library only.

- `New(Config)` with `Discover`, `BuildAuthorizationRequest` (PKCE S256, state, nonce), `ValidateCallback`
  (constant-time state, RFC 9207 `iss`, repeated parameters refused), `ExchangeCode` (ID token verification with the
  nonce), `RefreshToken` (rotation required, one request for concurrent calls with the same token, one immediate retry
  of a lost answer, `CodeRefreshOutcomeUnknown`), `RevokeToken` (RFC 7009), `BuildEndSessionURL` and
  `VerifyAccessToken` (RS256, PS256 and ES256, by the key's own algorithm).
- `RequireAccessToken`: `net/http` middleware that verifies the access token of a request.
- A token answer the client cannot use has its tokens revoked before the error is returned.
- A caller that gives up does not lose tokens: once a code exchange is sent, or a refresh has started, the end of the
  context no longer stops the call.
- `*Error` with a stable `Code` for every failure.
- The tests run the shared conformance vectors of the Rakomi server-side SDKs (`conformance/v1`).

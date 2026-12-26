package rakomi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// DefaultScope is the scope of an authorization request that names none.
const DefaultScope = "openid profile email"

const (
	// The server hands a rotation whose answer was lost to an identical retry for 10 s: a refresh request ends within
	// 6 s, and its one retry starts within 8 s.
	refreshTimeout = 6 * time.Second
	retryDeadline  = 8 * time.Second
	maxRetryAfter  = 120 * time.Second
)

// extraParameters is what AuthorizationParams.Extra may set.
var extraParameters = []string{"prompt", "login_hint", "resource", "ui_locales", "max_age", "acr_values"}

// transientStatuses mean that the request was not handled: a refresh token was not used.
var transientStatuses = []int{408, 429, 503, 521, 522, 523}

// definitiveRefreshErrors end the session: the retry of a lost refresh is settled by them.
var definitiveRefreshErrors = []string{"invalid_grant", "invalid_client", "unauthorized_client", "access_denied"}

// TokenTypeHint is the kind of token RevokeToken revokes (RFC 7009, section 2.1).
type TokenTypeHint string

const (
	RefreshTokenHint TokenTypeHint = "refresh_token"
	AccessTokenHint  TokenTypeHint = "access_token"
)

// AuthorizationParams is the input of BuildAuthorizationRequest.
type AuthorizationParams struct {
	// RedirectURI is where the browser comes back to: https; http only on 127.0.0.1, [::1] or localhost; or a
	// reverse-DNS private-use scheme such as com.example.app:/callback; never a fragment or a "*".
	RedirectURI string
	// Scope is DefaultScope when empty.
	Scope string
	// Extra may set prompt, login_hint, resource, ui_locales, max_age and acr_values, nothing else.
	Extra map[string]string
}

// AuthorizationRequest is what a sign-in starts with. Redirect the browser to URL; keep State, Nonce and CodeVerifier on
// the server side, in the user's session, until the callback.
type AuthorizationRequest struct {
	URL          string
	State        string
	Nonce        string
	CodeVerifier string
}

// String shows none of the three values to keep.
func (r AuthorizationRequest) String() string {
	return redacted("rakomi.AuthorizationRequest", slog.String("URL", withoutQuery(r.URL)))
}

// GoString is String.
func (r AuthorizationRequest) GoString() string { return r.String() }

// LogValue is String for log/slog.
func (r AuthorizationRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// CodeExchange is the input of ExchangeCode.
type CodeExchange struct {
	// Code is what ValidateCallback returned.
	Code string
	// CodeVerifier and Nonce are the ones stored for this sign-in.
	CodeVerifier string
	Nonce        string
	// RedirectURI is the one of the authorization request.
	RedirectURI string
}

// String shows only the redirect URI.
func (e CodeExchange) String() string {
	return redacted("rakomi.CodeExchange", slog.String("RedirectURI", e.RedirectURI))
}

// GoString is String.
func (e CodeExchange) GoString() string { return e.String() }

// LogValue is String for log/slog.
func (e CodeExchange) LogValue() slog.Value { return slog.StringValue(e.String()) }

// Tokens are the tokens of a code exchange or a refresh.
type Tokens struct {
	AccessToken string
	// TokenType is Bearer or DPoP, as the server sent it.
	TokenType string
	// ExpiresIn is how long the access token is valid for, 0 when the server did not say.
	ExpiresIn time.Duration
	// RefreshToken is "" when the server sent none. After a refresh it is a new one: store it before you use
	// AccessToken.
	RefreshToken string
	// IDToken is "" when the answer had none, for example for a scope without openid.
	IDToken string
	// Scope is the scope granted, "" when the server did not say.
	Scope string
	// IDTokenClaims are the claims of the verified ID token, nil when the answer had none.
	IDTokenClaims map[string]any
}

// String shows no token and no claim.
func (t Tokens) String() string {
	return redacted("rakomi.Tokens", slog.String("TokenType", t.TokenType),
		slog.Duration("ExpiresIn", t.ExpiresIn), slog.String("Scope", t.Scope))
}

// GoString is String.
func (t Tokens) GoString() string { return t.String() }

// LogValue is String for log/slog.
func (t Tokens) LogValue() slog.Value { return slog.StringValue(t.String()) }

// EndSessionParams is the input of BuildEndSessionURL. Every field may be empty.
type EndSessionParams struct {
	// IDTokenHint is the ID token of the session to end.
	IDTokenHint string
	// PostLogoutRedirectURI is where the browser comes back to after the logout.
	PostLogoutRedirectURI string
	// State is a fresh random value when empty.
	State string
	// UILocales are the languages the user prefers.
	UILocales string
}

// String does not show the ID token.
func (p EndSessionParams) String() string {
	return redacted("rakomi.EndSessionParams", slog.String("PostLogoutRedirectURI", p.PostLogoutRedirectURI))
}

// GoString is String.
func (p EndSessionParams) GoString() string { return p.String() }

// LogValue is String for log/slog.
func (p EndSessionParams) LogValue() slog.Value { return slog.StringValue(p.String()) }

// EndSessionRequest is a logout. Redirect the browser to URL; compare State with the one returned to the
// post_logout_redirect_uri.
type EndSessionRequest struct {
	URL   string
	State string
}

// String does not show the query, which may hold the ID token.
func (r EndSessionRequest) String() string {
	return redacted("rakomi.EndSessionRequest", slog.String("URL", withoutQuery(r.URL)))
}

// GoString is String.
func (r EndSessionRequest) GoString() string { return r.String() }

// LogValue is String for log/slog.
func (r EndSessionRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// BuildAuthorizationRequest starts a sign-in: the URL to send the browser to, with PKCE S256 and a fresh state and
// nonce. The client keeps none of them.
func (c *Client) BuildAuthorizationRequest(ctx context.Context, params AuthorizationParams) (*AuthorizationRequest, error) {
	if err := c.needClientID(); err != nil {
		return nil, err
	}
	for name, value := range params.Extra {
		if !slices.Contains(extraParameters, name) {
			return nil, invalidOption("Extra may only set " + strings.Join(extraParameters, ", "))
		}
		if err := needText(value, name); err != nil {
			return nil, err
		}
	}
	if err := checkRedirectURI(params.RedirectURI, "redirect_uri"); err != nil {
		return nil, err
	}
	scope := params.Scope
	if scope == "" {
		scope = DefaultScope
	}
	if err := needText(scope, "scope"); err != nil {
		return nil, err
	}
	discovery, _, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	request := &AuthorizationRequest{State: randomValue(), Nonce: randomValue(), CodeVerifier: randomValue()}
	challenge := sha256.Sum256([]byte(request.CodeVerifier))
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.clientID},
		"redirect_uri":          {params.RedirectURI},
		"scope":                 {scope},
		"state":                 {request.State},
		"nonce":                 {request.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	for name, value := range params.Extra {
		query.Set(name, value)
	}
	request.URL = withQuery(discovery.AuthorizationEndpoint, query)
	return request, nil
}

// ValidateCallback checks the query parameters sent to the redirect URI (r.URL.Query()) and returns the authorization
// code.
//
// state must equal expectedState, compared in constant time. iss must be present when the issuer advertises RFC 9207,
// and must equal the issuer exactly whenever it is present. An error parameter is an *Error with the code
// "oauth/<error>". A repeated code, state or iss is refused (RFC 6749, section 3.1).
func (c *Client) ValidateCallback(ctx context.Context, query url.Values, expectedState string) (string, error) {
	for _, name := range []string{"code", "state", "iss"} {
		if len(query[name]) > 1 {
			return "", newError(CodeInvalidRequest, "the callback repeats %s", name)
		}
	}
	if expectedState == "" || !sameSecret(query.Get("state"), expectedState) {
		return "", newError(CodeStateMismatch, "the callback's state is not the one stored for this sign-in")
	}
	issuerIsRight := query.Get("iss") == c.issuer
	if !query.Has("iss") {
		discovery, _, err := c.discover(ctx)
		if err != nil {
			return "", err
		}
		issuerIsRight = !discovery.AuthorizationResponseIssParameterSupported
	}
	if !issuerIsRight {
		return "", newError(CodeIssuerMismatch, "the callback does not name the configured issuer in iss")
	}
	if query.Has("error") {
		return "", sentError("the authorization server answered with an error", query.Get("error"),
			query.Get("error_description"))
	}
	code := query.Get("code")
	if code == "" {
		return "", newError(CodeInvalidRequest, "the callback carries no authorization code")
	}
	return code, nil
}

// ExchangeCode exchanges an authorization code for tokens and verifies the ID token of the answer with the nonce you
// stored. An empty nonce is refused before any request.
//
// Once the request is sent, the end of ctx no longer stops the call: the tokens of a session the server has started are
// always returned, or revoked when they cannot be used. Each request still ends within Config.Timeout.
func (c *Client) ExchangeCode(ctx context.Context, exchange CodeExchange) (*Tokens, error) {
	if err := c.needClientID(); err != nil {
		return nil, err
	}
	if exchange.Nonce == "" {
		return nil, newError(CodeMissingNonce, "ExchangeCode needs the nonce stored for this sign-in")
	}
	form := url.Values{"grant_type": {"authorization_code"}}
	for name, value := range map[string]string{
		"code": exchange.Code, "redirect_uri": exchange.RedirectURI, "code_verifier": exchange.CodeVerifier,
	} {
		if err := needText(value, name); err != nil {
			return nil, err
		}
		form.Set(name, value)
	}
	discovery, _, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, contextError(CodeNetworkError, ctx.Err())
	}
	ctx = context.WithoutCancel(ctx)
	got, _, err := c.post(ctx, discovery.TokenEndpoint, form, c.timeout)
	if err != nil {
		return nil, err
	}
	return c.tokenAnswer(ctx, got, exchange.Nonce, false)
}

// flight is a refresh in progress, shared by the callers that ask to refresh the same token at the same time.
type flight struct {
	done   chan struct{}
	tokens *Tokens
	err    error
}

// RefreshToken exchanges a refresh token for new tokens. scope is "" for the scope the token has. Rakomi rotates the
// refresh token on every use: store the new one BEFORE you use the new access token.
//
// Concurrent calls of one client with the same token share one request, also when their scopes differ: the first one's
// is asked for. When the answer is lost (none arrived, or a 5xx other than 503 and 521 to 523) within 8 seconds, the
// request is sent once more at once; when that does not settle it, the code is CodeRefreshOutcomeUnknown: end the
// session and never present that refresh token again. CodeNetworkError and every "discovery/" code mean that nothing was
// sent: the refresh token is still good, try again later.
//
// ctx stops the call only before it starts: a refresh given up on the way would lose the new refresh token. The call ends
// by itself within a few requests' timeouts; store its result even when the browser has gone away.
func (c *Client) RefreshToken(ctx context.Context, refreshToken, scope string) (*Tokens, error) {
	if err := c.needClientID(); err != nil {
		return nil, err
	}
	if err := needText(refreshToken, "refreshToken"); err != nil {
		return nil, err
	}
	if scope != "" {
		if err := needText(scope, "scope"); err != nil {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, contextError(CodeNetworkError, ctx.Err())
	}

	// First of all: a call that waited for anything before it joins could find the flight over and present a token that
	// is spent, which the server answers by ending the user's sessions.
	c.flightsLock.Lock()
	if f := c.flights[refreshToken]; f != nil {
		c.flightsLock.Unlock()
		<-f.done
		return f.tokens.clone(), f.err
	}
	// What a panic of the caller's transport leaves to those that wait.
	f := &flight{done: make(chan struct{}), err: refreshOutcomeUnknown()}
	c.flights[refreshToken] = f
	c.flightsLock.Unlock()
	defer func() {
		c.flightsLock.Lock()
		delete(c.flights, refreshToken)
		c.flightsLock.Unlock()
		close(f.done)
	}()
	f.tokens, f.err = c.refreshOnce(context.WithoutCancel(ctx), refreshToken, scope)
	return f.tokens.clone(), f.err
}

// clone is a copy of its own for every caller of a shared refresh.
func (t *Tokens) clone() *Tokens {
	if t == nil {
		return nil
	}
	copied := *t
	copied.IDTokenClaims, _ = cloneJSON(t.IDTokenClaims).(map[string]any)
	return &copied
}

func cloneJSON(value any) any {
	switch value := value.(type) {
	case map[string]any:
		if value == nil {
			return value
		}
		copied := make(map[string]any, len(value))
		for name, member := range value {
			copied[name] = cloneJSON(member)
		}
		return copied
	case []any:
		copied := make([]any, len(value))
		for i, item := range value {
			copied[i] = cloneJSON(item)
		}
		return copied
	}
	return value
}

func refreshOutcomeUnknown() *Error {
	return newError(CodeRefreshOutcomeUnknown, "the answer to the refresh was lost and the server may have rotated "+
		"the token: end the session and never present this refresh token again")
}

func (c *Client) refreshOnce(ctx context.Context, refreshToken, scope string) (*Tokens, error) {
	discovery, _, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	endpoint := discovery.TokenEndpoint
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if scope != "" {
		form.Set("scope", scope)
	}
	timeout := min(c.timeout, refreshTimeout)
	monotonic, clock := c.monotonic(), c.clock()
	got, notSent, err := c.post(ctx, endpoint, form, timeout)
	if notSent {
		return nil, err
	}
	if err != nil || mayHaveRotated(got.status) {
		// The larger of the two clocks: the monotonic one can stop while the machine sleeps, the other can be set back,
		// and either alone could allow a retry the server treats as reuse.
		if max(c.monotonic().Sub(monotonic), c.clock().Sub(clock)) > retryDeadline {
			return nil, refreshOutcomeUnknown()
		}
		// A retry that was not sent settles nothing either: the first request may have rotated the token.
		got, _, err = c.post(ctx, endpoint, form, timeout)
		if err != nil || !isSettled(got) {
			return nil, refreshOutcomeUnknown()
		}
	}
	return c.tokenAnswer(ctx, got, "", true)
}

// RevokeToken revokes a token (RFC 7009). It succeeds for an unknown token too. An empty hint is RefreshTokenHint.
func (c *Client) RevokeToken(ctx context.Context, token string, hint TokenTypeHint) error {
	if err := c.needClientID(); err != nil {
		return err
	}
	if err := needText(token, "token"); err != nil {
		return err
	}
	switch hint {
	case "":
		hint = RefreshTokenHint
	case RefreshTokenHint, AccessTokenHint:
	default:
		return invalidOption("the hint must be refresh_token or access_token")
	}
	discovery, _, err := c.discover(ctx)
	if err != nil {
		return err
	}
	if discovery.RevocationEndpoint == "" {
		return newError(CodeUnsupportedOperation, "the issuer publishes no revocation_endpoint")
	}
	form := url.Values{"token": {token}, "token_type_hint": {string(hint)}}
	got, _, err := c.post(ctx, discovery.RevocationEndpoint, form, c.timeout)
	if err != nil {
		return err
	}
	if !got.ok() {
		return c.endpointError(got, "revocation endpoint")
	}
	return nil
}

// BuildEndSessionURL returns the logout URL to send the browser to (OpenID Connect RP-Initiated Logout 1.0). It does not
// request that URL.
func (c *Client) BuildEndSessionURL(ctx context.Context, params EndSessionParams) (*EndSessionRequest, error) {
	if err := c.needClientID(); err != nil {
		return nil, err
	}
	query := url.Values{"client_id": {c.clientID}}
	if params.PostLogoutRedirectURI != "" {
		if err := checkRedirectURI(params.PostLogoutRedirectURI, "post_logout_redirect_uri"); err != nil {
			return nil, err
		}
	}
	state := params.State
	if state == "" {
		state = randomValue()
	}
	for name, value := range map[string]string{
		"id_token_hint": params.IDTokenHint, "post_logout_redirect_uri": params.PostLogoutRedirectURI,
		"ui_locales": params.UILocales, "state": state,
	} {
		if value == "" {
			continue
		}
		if err := needText(value, name); err != nil {
			return nil, err
		}
		query.Set(name, value)
	}
	discovery, _, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	if discovery.EndSessionEndpoint == "" {
		return nil, newError(CodeUnsupportedOperation, "the issuer publishes no end_session_endpoint")
	}
	return &EndSessionRequest{URL: withQuery(discovery.EndSessionEndpoint, query), State: state}, nil
}

// ── token and revocation endpoints ───────────────────────────────────────────────────────────────────────────────

// post sends a form with the client's authentication (RFC 6749, section 2.3). notSent: it was certainly not sent.
func (c *Client) post(ctx context.Context, endpoint string, form url.Values, timeout time.Duration) (_ *answer, notSent bool, _ error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fields, header := make(url.Values, len(form)+2), http.Header{}
	for name, values := range form {
		fields[name] = values
	}
	switch {
	case c.secret == "":
		fields.Set("client_id", c.clientID)
	case c.authMethod == ClientSecretPost:
		fields.Set("client_id", c.clientID)
		fields.Set("client_secret", c.secret)
	default:
		pair := url.QueryEscape(c.clientID) + ":" + url.QueryEscape(c.secret)
		header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(pair)))
	}
	got, notSent, err := c.http.post(ctx, endpoint, header, fields.Encode())
	if err == nil {
		return got, false, nil
	}
	message := "no answer arrived from the authorization server"
	if notSent {
		message = "the request was not sent to the authorization server"
	}
	return nil, notSent, newError(CodeNetworkError, "%s", message).because(c.http.safeCause(err))
}

// safeCause is the part of a failure that cannot quote the form: a transport of the caller's own may put anything in
// its error.
func (t *transport) safeCause(err error) error {
	for _, known := range []error{context.Canceled, context.DeadlineExceeded, ErrNotSent, errTooLarge} {
		if errors.Is(err, known) {
			return known
		}
	}
	if t.traced {
		return err
	}
	return nil
}

func (c *Client) tokenAnswer(ctx context.Context, got *answer, nonce string, refresh bool) (*Tokens, error) {
	if !got.ok() {
		return nil, c.endpointError(got, "token endpoint")
	}
	body, _ := parseObject(got.body, true)
	tokens, err := c.usableTokens(ctx, body, nonce, refresh)
	if err == nil {
		return tokens, nil
	}
	// The session the dropped answer started must not outlive the error.
	if token := text(body, "refresh_token"); token != "" {
		c.revokeDropped(ctx, token, RefreshTokenHint)
	}
	if token := text(body, "access_token"); token != "" && !refresh {
		c.revokeDropped(ctx, token, AccessTokenHint)
	}
	return nil, err
}

func (c *Client) usableTokens(ctx context.Context, body map[string]any, nonce string, refresh bool) (*Tokens, error) {
	unusable := func(reason string) error { return newError(CodeInvalidTokenResponse, "the token answer %s", reason) }
	tokens := &Tokens{
		AccessToken:  text(body, "access_token"),
		TokenType:    text(body, "token_type"),
		RefreshToken: text(body, "refresh_token"),
		IDToken:      text(body, "id_token"),
		Scope:        text(body, "scope"),
	}
	if tokens.AccessToken == "" {
		return nil, unusable("has no access_token")
	}
	if !strings.EqualFold(tokens.TokenType, "Bearer") && !strings.EqualFold(tokens.TokenType, "DPoP") {
		return nil, unusable("has no usable token_type")
	}
	if value := body["expires_in"]; value != nil {
		number, _ := value.(json.Number)
		seconds, err := number.Int64()
		if err != nil {
			return nil, unusable("has an expires_in that is not an integer")
		}
		const most = int64(1<<63-1) / int64(time.Second)
		tokens.ExpiresIn = time.Duration(min(max(seconds, 0), most)) * time.Second
	}
	if refresh && tokens.RefreshToken == "" {
		return nil, unusable("has no new refresh_token")
	}
	if value := body["id_token"]; value != nil {
		if _, isString := value.(string); !isString {
			return nil, unusable("has an id_token that is not a string")
		}
		claims, err := c.verifyIDToken(ctx, tokens.IDToken, nonce, !refresh)
		if err != nil {
			return nil, err
		}
		tokens.IDTokenClaims = claims
	}
	return tokens, nil
}

// revokeDropped revokes a token of an answer that is not returned. A failure is logged without the token.
func (c *Client) revokeDropped(ctx context.Context, token string, hint TokenTypeHint) {
	if err := c.RevokeToken(ctx, token, hint); err != nil {
		c.warn(ctx, "rakomi: the "+string(hint)+" of a dropped token answer was not revoked", ErrorCode(err))
	}
}

// endpointError is the refusal in an answer that is not a 2xx.
func (c *Client) endpointError(got *answer, endpoint string) *Error {
	body, _ := parseObject(got.body, true)
	sent, description := text(body, "error"), text(body, "error_description")
	message := "the " + endpoint + " answered HTTP " + strconv.Itoa(got.status)
	var failed *Error
	if slices.Contains(transientStatuses, got.status) {
		failed = newError(CodeTemporarilyUnavailable, "%s", message)
		failed.OAuthError, failed.OAuthErrorDescription = sent, description
		failed.RetryAfter = retryAfter(got.header.Get("Retry-After"), c.clock())
	} else {
		if got.status == http.StatusUnauthorized && body["error"] == nil {
			sent = "invalid_client"
		}
		failed = sentError(message, sent, description)
	}
	failed.Status = got.status
	failed.RequestID = got.header.Get("X-Request-Id")
	if failed.RequestID == "" {
		failed.RequestID = text(body, "request_id")
	}
	return failed
}

// mayHaveRotated is a 5xx after which the server may have rotated the refresh token.
func mayHaveRotated(status int) bool {
	return status >= 500 && !slices.Contains(transientStatuses, status)
}

// isSettled is a success, or a rejection that ends the session.
func isSettled(got *answer) bool {
	switch {
	case got.ok():
		return true
	case got.status >= 500 || slices.Contains(transientStatuses, got.status):
		return false
	}
	body, _ := parseObject(got.body, true)
	if body["error"] == nil {
		return got.status == http.StatusUnauthorized
	}
	return slices.Contains(definitiveRefreshErrors, text(body, "error"))
}

// retryAfter is the time a Retry-After header names, in seconds or as a date.
func retryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value != "" && strings.Trim(value, "0123456789") == "" {
		seconds, err := strconv.ParseInt(value, 10, 32)
		if err != nil {
			return maxRetryAfter
		}
		return min(time.Duration(seconds)*time.Second, maxRetryAfter)
	}
	date, err := http.ParseTime(value)
	if err != nil {
		return 0
	}
	wait := date.Sub(now)
	if whole := wait.Truncate(time.Second); whole < wait {
		wait = whole + time.Second
	}
	return min(max(wait, 0), maxRetryAfter)
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────────────────────

func checkRedirectURI(uri, name string) error {
	if reason := redirectShapeError(uri); reason != "" {
		return newError(CodeInvalidRequest, "%s %s", name, reason)
	}
	return nil
}

// sameSecret compares in constant time.
func sameSecret(value, expected string) bool {
	return subtle.ConstantTimeCompare([]byte(value), []byte(expected)) == 1
}

// randomValue is 32 random bytes as base64url. crypto/rand never fails: it ends the program instead.
func randomValue() string {
	var data [32]byte
	_, _ = rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}

// withQuery appends parameters to a URL and keeps the query it has.
func withQuery(address string, query url.Values) string {
	address, _, _ = strings.Cut(address, "#")
	separator := "?"
	if _, own, found := strings.Cut(address, "?"); found {
		separator = "&"
		if own == "" {
			separator = ""
		}
	}
	return address + separator + query.Encode()
}

func withoutQuery(address string) string {
	address, _, _ = strings.Cut(address, "?")
	return address
}

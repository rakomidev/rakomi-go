package rakomi

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const testIssuer = "https://issuer.test/t/tn_test"

var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func rsaJWK(kid, alg string, key *rsa.PublicKey) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "alg": alg, "use": "sig", "n": b64(key.N.Bytes()),
		"e": b64(big.NewInt(int64(key.E)).Bytes())}
}

// issuer is a fake issuer: the round tripper of a client.
type issuer struct {
	sync.Mutex
	now     time.Time
	keys    []map[string]any
	headers http.Header // of the key set
	extra   map[string]any
	down    bool
	counts  map[string]int
	// token answers the token endpoint, outside the lock.
	token func(form url.Values) (*http.Response, error)
}

func newIssuer() *issuer {
	return &issuer{
		now:     time.Unix(1798761600, 0),
		keys:    []map[string]any{rsaJWK("k1", "RS256", &testKey().PublicKey)},
		headers: http.Header{},
		counts:  map[string]int{},
	}
}

func jsonAnswer(status int, body any) *http.Response {
	data, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(data)))}
}

func (s *issuer) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	path := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	if strings.Contains(r.URL.Path, "oauth-authorization-server") {
		path = "metadata"
	}
	s.Lock()
	s.counts[path]++
	token, down := s.token, s.down
	defer s.Unlock()
	if down {
		return nil, errors.New("down")
	}
	switch path {
	case "metadata":
		doc := map[string]any{
			"issuer": testIssuer, "authorization_endpoint": testIssuer + "/oauth/authorize",
			"token_endpoint": testIssuer + "/oauth/token", "revocation_endpoint": testIssuer + "/oauth/revoke",
			"jwks_uri": testIssuer + "/jwks", "response_types_supported": []string{"code"},
		}
		for name, value := range s.extra {
			doc[name] = value
		}
		return jsonAnswer(200, doc), nil
	case "jwks":
		answer := jsonAnswer(200, map[string]any{"keys": s.keys})
		answer.Header = s.headers.Clone()
		return answer, nil
	case "revoke":
		return jsonAnswer(200, map[string]any{}), nil
	case "token":
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		s.Unlock()
		defer s.Lock()
		answer, err := token(form)
		if r.Context().Err() != nil {
			return nil, r.Context().Err() // what net/http does when the caller has given up
		}
		return answer, err
	}
	return jsonAnswer(404, nil), nil
}

func (s *issuer) count(path string) int {
	s.Lock()
	defer s.Unlock()
	return s.counts[path]
}

func (s *issuer) set(change func()) {
	s.Lock()
	defer s.Unlock()
	change()
}

func (s *issuer) time() time.Time {
	s.Lock()
	defer s.Unlock()
	return s.now
}

func (s *issuer) advance(d time.Duration) { s.set(func() { s.now = s.now.Add(d) }) }

func (s *issuer) client(t *testing.T) *Client {
	t.Helper()
	client, err := New(Config{Issuer: testIssuer, ClientID: "client-1", HTTPClient: &http.Client{Transport: s},
		Clock: s.time, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	client.monotonic = s.time
	return client
}

func sign(kid string, claims map[string]any) string {
	return signWith(map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": kid}, claims)
}

func signWith(header, claims map[string]any) string {
	head, _ := json.Marshal(header)
	payload, _ := json.Marshal(claims)
	signed := b64(head) + "." + b64(payload)
	return signed + "." + b64(signRS256(signed))
}

func signRS256(signed string) []byte {
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, testKey(), crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return signature
}

func (s *issuer) claims() map[string]any {
	now := s.time().Unix()
	return map[string]any{"iss": testIssuer, "aud": "https://api.test", "sub": "u1", "tenant_id": "tn_test", "jti": "j1",
		"sid": "s1", "email": "a@b.test", "rkm_env": "live", "iat": now, "exp": now + 3000, "client_id": "client-1"}
}

var testChecks = AccessTokenChecks{Audience: "https://api.test"}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if got := ErrorCode(err); got != code {
		t.Fatalf("got %q (%v), want %q", got, err, code)
	}
}

func rotated(url.Values) (*http.Response, error) {
	return jsonAnswer(200, map[string]any{"access_token": "at", "token_type": "Bearer", "refresh_token": "rt2"}), nil
}

// ── configuration ────────────────────────────────────────────────────────────────────────────────────────────────

func TestNewRefusesUnusableOptions(t *testing.T) {
	for name, config := range map[string]Config{
		"blank client id":    {Issuer: testIssuer, ClientID: " "},
		"blank secret":       {Issuer: testIssuer, ClientID: "c", ClientSecret: "\t"},
		"method, no secret":  {Issuer: testIssuer, ClientID: "c", AuthMethod: ClientSecretBasic},
		"unknown method":     {Issuer: testIssuer, ClientID: "c", ClientSecret: "s", AuthMethod: "private_key_jwt"},
		"negative timeout":   {Issuer: testIssuer, Timeout: -1},
		"unknown, no secret": {Issuer: testIssuer, AuthMethod: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(config)
			wantCode(t, err, CodeInvalidOption)
		})
	}
}

func TestClockToleranceIsClamped(t *testing.T) {
	for given, want := range map[time.Duration]time.Duration{
		0: 30 * time.Second, -1: 0, time.Minute: time.Minute, time.Hour: 120 * time.Second,
	} {
		client, err := New(Config{Issuer: testIssuer, ClockTolerance: given})
		if err != nil || client.tolerance != want {
			t.Errorf("%v: got %v (%v), want %v", given, client.tolerance, err, want)
		}
	}
}

func TestIssuerShapes(t *testing.T) {
	for _, issuer := range []string{"https://a.test", "https://a.test:8443/t/x", "http://[::1]:3001/t/x", "http://LOCALHOST"} {
		if err := checkIssuer(issuer); err != nil {
			t.Errorf("%s: %v", issuer, err)
		}
	}
	for _, issuer := range []string{"https://", "https:a.test", "https://a.test:0", "https://a.test:99999", "//a.test",
		"http://127.0.0.2", "https://a.test/a b", "https://a\\b.test", "ftp://a.test", "https://a.test/#", "https://a.test?"} {
		wantCode(t, checkIssuer(issuer), CodeInvalidIssuer)
	}
}

// ── refresh ──────────────────────────────────────────────────────────────────────────────────────────────────────

func TestConcurrentRefreshesShareOneRequest(t *testing.T) {
	synctest.Test(t, concurrentRefreshesShareOneRequest)
}

func concurrentRefreshesShareOneRequest(t *testing.T) {
	s := newIssuer()
	started, release := make(chan struct{}), make(chan struct{})
	s.token = func(form url.Values) (*http.Response, error) {
		close(started) // panics on a second request
		<-release
		claims := s.claims()
		claims["aud"] = "client-1"
		return jsonAnswer(200, map[string]any{"access_token": "at", "token_type": "Bearer", "refresh_token": "rt2",
			"id_token": sign("k1", claims)}), nil
	}
	client := s.client(t)
	results := make(chan *Tokens, 20)
	call := func() {
		tokens, err := client.RefreshToken(context.Background(), "rt1", "")
		if err != nil {
			t.Error(err)
			tokens = &Tokens{}
		}
		results <- tokens
	}
	go call()
	<-started
	for range 19 {
		go call()
	}
	synctest.Wait()
	close(release)
	for range 20 {
		tokens := <-results
		if tokens.RefreshToken != "rt2" || tokens.IDTokenClaims["sub"] != "u1" {
			t.Errorf("got %+v", tokens)
		} else {
			tokens.IDTokenClaims["sub"] = "changed" // every caller has a copy of its own
		}
	}
	if len(client.flights) != 0 {
		t.Error("the flight is still there")
	}
}

func TestDifferentTokensRefreshInParallel(t *testing.T) {
	s := newIssuer()
	var both sync.WaitGroup
	both.Add(2)
	s.token = func(form url.Values) (*http.Response, error) {
		both.Done()
		both.Wait() // returns only when both requests are there
		return rotated(form)
	}
	client := s.client(t)
	var calls sync.WaitGroup
	for _, token := range []string{"a", "b"} {
		calls.Go(func() {
			if _, err := client.RefreshToken(context.Background(), token, ""); err != nil {
				t.Error(err)
			}
		})
	}
	calls.Wait()
}

func TestACallerThatGivesUpDoesNotLoseTheTokens(t *testing.T) {
	for name, call := range map[string]func(*Client, context.Context) (*Tokens, error){
		"refresh": func(c *Client, ctx context.Context) (*Tokens, error) { return c.RefreshToken(ctx, "rt1", "") },
		"exchange": func(c *Client, ctx context.Context) (*Tokens, error) {
			return c.ExchangeCode(ctx, CodeExchange{Code: "c", CodeVerifier: "v", Nonce: "n", RedirectURI: "https://a.test/cb"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newIssuer()
			client := s.client(t)
			ctx, cancel := context.WithCancel(context.Background())
			s.token = func(form url.Values) (*http.Response, error) {
				cancel()
				return rotated(form)
			}
			tokens, err := call(client, ctx)
			if err != nil || tokens.RefreshToken != "rt2" {
				t.Fatalf("got %v, %v", tokens, err)
			}
			// Given up before the start: nothing is sent.
			_, err = call(client, ctx)
			wantCode(t, err, CodeNetworkError)
			if !errors.Is(err, context.Canceled) || s.count("token") != 1 {
				t.Errorf("got %v after %d requests", err, s.count("token"))
			}
		})
	}
}

func TestAPanicOfTheTransportFreesThoseThatWait(t *testing.T) {
	synctest.Test(t, aPanicOfTheTransportFreesThoseThatWait)
}

func aPanicOfTheTransportFreesThoseThatWait(t *testing.T) {
	s := newIssuer()
	started, release := make(chan struct{}), make(chan struct{})
	s.token = func(url.Values) (*http.Response, error) {
		close(started)
		<-release
		panic("transport")
	}
	client := s.client(t)
	go func() {
		defer func() { _ = recover() }()
		_, _ = client.RefreshToken(context.Background(), "rt1", "")
	}()
	<-started
	waiter := make(chan error)
	go func() {
		_, err := client.RefreshToken(context.Background(), "rt1", "")
		waiter <- err
	}()
	synctest.Wait()
	close(release)
	wantCode(t, <-waiter, CodeRefreshOutcomeUnknown)
}

func TestTheRetryDeadlineUsesTheLargerClock(t *testing.T) {
	for _, stopped := range []string{"monotonic", "wall"} {
		t.Run(stopped, func(t *testing.T) {
			s := newIssuer()
			client := s.client(t)
			still := func() time.Time { return time.Unix(1798761600, 0) }
			if stopped == "monotonic" {
				client.monotonic = still
			} else {
				client.clock = still
			}
			s.token = func(url.Values) (*http.Response, error) {
				s.advance(8*time.Second + time.Millisecond)
				return jsonAnswer(500, nil), nil
			}
			_, err := client.RefreshToken(context.Background(), "rt1", "")
			wantCode(t, err, CodeRefreshOutcomeUnknown)
			if s.count("token") != 1 {
				t.Errorf("%d requests", s.count("token"))
			}
		})
	}
}

// ── discovery and keys ───────────────────────────────────────────────────────────────────────────────────────────

func TestDiscoveryIsSharedKeptAndPaused(t *testing.T) {
	synctest.Test(t, discoveryIsSharedKeptAndPaused)
}

func discoveryIsSharedKeptAndPaused(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	release := make(chan struct{})
	client.http.client.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		<-release
		return s.RoundTrip(r)
	})
	var calls sync.WaitGroup
	for range 20 {
		calls.Go(func() {
			if _, err := client.Discover(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	synctest.Wait()
	close(release)
	calls.Wait()
	s.advance(299 * time.Second)
	_, _ = client.Discover(context.Background())
	if got := s.count("metadata"); got != 1 {
		t.Fatalf("%d reads", got)
	}
	s.advance(time.Second)
	s.set(func() { s.down = true })
	for range 3 {
		_, err := client.Discover(context.Background())
		wantCode(t, err, CodeDiscoveryFailed)
	}
	if got := s.count("metadata"); got != 2 {
		t.Fatalf("%d reads, the failure is not kept", got)
	}
	s.set(func() { s.down = false })
	s.advance(5 * time.Second)
	if _, err := client.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestOneCallersContextDoesNotEndTheRead(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.Discover(gone)
	if err != nil {
		wantCode(t, err, CodeDiscoveryFailed)
		if !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	}
	if _, err := client.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := s.count("metadata"); got != 1 {
		t.Errorf("%d reads", got)
	}
}

func TestAPanicWhileReadingIsAnError(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	client.http.client.Transport = roundTripper(func(*http.Request) (*http.Response, error) { panic("transport") })
	_, err := client.Discover(context.Background())
	wantCode(t, err, CodeDiscoveryFailed)
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestKeysAreReadAgainAndSurviveAnOutage(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	verify := func() error {
		_, err := client.VerifyAccessToken(context.Background(), sign("k1", s.claims()), testChecks)
		return err
	}
	check := func(reads int) {
		t.Helper()
		if err := verify(); err != nil {
			t.Fatal(err)
		}
		if got := s.count("jwks"); got != reads {
			t.Fatalf("%d reads of the keys, want %d", got, reads)
		}
	}
	check(1)
	s.advance(299 * time.Second)
	check(1)
	s.advance(time.Second)
	check(2)
	s.set(func() { s.down = true })
	s.advance(300 * time.Second)
	check(3) // failed; the keys kept are used
	check(3)
	s.advance(3299 * time.Second)
	check(4)
	s.advance(time.Second) // 3600 s after the last good read
	wantCode(t, verify(), CodeJWKSFetchFailed)
	s.set(func() { s.down = false })
	s.advance(5 * time.Second)
	if err := verify(); err != nil {
		t.Fatal(err)
	}
}

func TestAShortMaxAgeKeepsKeysForFiveSeconds(t *testing.T) {
	s := newIssuer()
	s.headers.Set("Cache-Control", "public, max-age=0")
	client := s.client(t)
	for _, want := range []int{1, 1, 2} {
		if _, err := client.VerifyAccessToken(context.Background(), sign("k1", s.claims()), testChecks); err != nil {
			t.Fatal(err)
		}
		if got := s.count("jwks"); got != want {
			t.Fatalf("%d reads, want %d", got, want)
		}
		if want == 1 {
			s.advance(2500 * time.Millisecond)
		}
	}
}

func TestAnUnknownKidReadsTheKeysOncePer30Seconds(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	verify := func(kid string) error {
		_, err := client.VerifyAccessToken(context.Background(), sign(kid, s.claims()), testChecks)
		return err
	}
	wantCode(t, verify("k2"), CodeJWKSNoMatchingKey)
	wantCode(t, verify("k2"), CodeJWKSNoMatchingKey)
	if got := s.count("jwks"); got != 1 {
		t.Fatalf("%d reads", got)
	}
	s.advance(30 * time.Second)
	s.set(func() { s.keys = append(s.keys, rsaJWK("k2", "RS256", &testKey().PublicKey)) })
	if err := verify("k2"); err != nil {
		t.Fatal(err)
	}
	s.advance(30 * time.Second)
	s.set(func() { s.down = true })
	wantCode(t, verify("k3"), CodeJWKSFetchFailed)
	wantCode(t, verify("k3"), CodeJWKSFetchFailed)
	if err := verify("k1"); err != nil {
		t.Fatal(err)
	}
	if got := s.count("jwks"); got != 3 {
		t.Fatalf("%d reads", got)
	}
}

func TestDiscoveryDocumentChecks(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"issuer": testIssuer, "authorization_endpoint": "https://login.test/a",
			"token_endpoint": testIssuer + "/token", "jwks_uri": "https://ISSUER.test:443/jwks",
			"response_types_supported": []string{"code"}}
	}
	parse := func(doc map[string]any, openID bool) error {
		data, _ := json.Marshal(doc)
		_, _, err := parseDiscovery(testIssuer, data, openID)
		return err
	}
	if err := parse(good(), false); err != nil {
		t.Fatal(err)
	}
	wantCode(t, parse(good(), true), CodeDiscoveryInvalidDocument) // subject_types_supported is missing
	for name, value := range map[string]any{
		"token_endpoint": "https://other.test/token", "jwks_uri": "https://issuer.test:8443/jwks",
		"revocation_endpoint": "https://other.test/revoke", "introspection_endpoint": "https://other.test/i",
		"userinfo_endpoint": 7, "end_session_endpoint": "http://localhost/x", "scopes_supported": "openid",
		"claims_supported": []any{1}, "response_types_supported": []any{}, "authorization_endpoint": "",
	} {
		doc := good()
		doc[name] = value
		if err := parse(doc, false); ErrorCode(err) != CodeDiscoveryInvalidDocument {
			t.Errorf("%s: %v", name, err)
		}
	}
	for body, want := range map[string]bool{
		`[]`: true, `{"issuer":`: true, "{\"a\":\"\xff\"}": true, `{} {}`: true,
		`{"a":"\ud800"}`: false, `{"a":"\udc00\ud800"}`: false, `{"a":` + strings.Repeat("[", 127): false,
		`{"issuer":1}`: false, `{"a":"\\ud800"}`: false,
	} {
		if _, moveOn, err := parseDiscovery(testIssuer, []byte(body), false); err == nil || moveOn != want {
			t.Errorf("%.20q: moves on %v (%v)", body, moveOn, err)
		}
	}
}

func TestStrictJSON(t *testing.T) {
	for body, good := range map[string]bool{
		`{"a":"\ud83d\ude00 \\ud800 \n"}`: true, " \t\r\n{}": true,
		`{"a":"\ud800"}`: false, `{"a":"\udc00"}`: false, `{"a":"\ud800\ud800"}`: false, `{"a":"\uD83Dx"}`: false,
		"{\"a\":\"\xff\"}": false, "\u00a0{}": false, "null": false, "{}{}": false, "": false,
		`{"a":` + strings.Repeat("[", 126) + strings.Repeat("]", 126) + "}": true,
		`{"a":` + strings.Repeat("[", 127) + strings.Repeat("]", 127) + "}": false,
	} {
		if _, err := parseObject([]byte(body), false); (err == nil) != good {
			t.Errorf("%.30q: %v", body, err)
		}
	}
}

func TestTheFailureThatSaysMostIsReported(t *testing.T) {
	for _, statuses := range [][2]int{{500, 404}, {404, 500}} {
		s := newIssuer()
		client := s.client(t)
		client.http.client.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "openid-configuration") {
				return jsonAnswer(statuses[1], nil), nil
			}
			return jsonAnswer(statuses[0], nil), nil
		})
		_, err := client.Discover(context.Background())
		var failed *Error
		if !errors.As(err, &failed) || failed.Code != CodeDiscoveryFailed || failed.Status != 500 {
			t.Errorf("%v: %v", statuses, err)
		}
	}
}

func TestAFailedReadOfExpiredKeysIsKept(t *testing.T) {
	s := newIssuer()
	s.headers.Set("Cache-Control", "max-age=10")
	client := s.client(t)
	verify := func() error {
		_, err := client.VerifyAccessToken(context.Background(), sign("k1", s.claims()), testChecks)
		return err
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	s.advance(10 * time.Second)
	s.set(func() { s.down = true })
	wantCode(t, verify(), CodeJWKSFetchFailed)
	wantCode(t, verify(), CodeJWKSFetchFailed)
	if got := s.count("jwks"); got != 2 {
		t.Errorf("%d reads", got)
	}
}

func TestKeySetChecks(t *testing.T) {
	for body, usable := range map[string]bool{
		`{"keys":[{"kty":"RSA","kid":1}]}`:           true,
		`{"keys":[{"kid":"a"}]}`:                     false,
		`{"keys":[7]}`:                               false,
		`{"keys":{}}`:                                false,
		`{"keys":[{"kty":"oct","k":"AA"}]}`:          false,
		`{"keys":[{"kty":"EC"},{"kty":"EC","d":1}]}`: false,
	} {
		if _, err := parseKeys([]byte(body)); (err == nil) != usable {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// ── tokens ───────────────────────────────────────────────────────────────────────────────────────────────────────

func TestATokenHasOneSpelling(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	token := sign("k1", s.claims())
	verify := func(token string) error {
		_, err := client.VerifyAccessToken(context.Background(), token, testChecks)
		return err
	}
	if err := verify(token); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string]string{
		"line break": token[:len(token)-4] + "\n" + token[len(token)-4:],
		"padding":    token + "==",
		"fourth":     token + ".",
		"space":      " " + token,
		"empty":      "",
		"no payload": "e30..AA",
	} {
		if err := verify(changed); ErrorCode(err) != CodeTokenMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A 2048-bit signature is 342 characters, the last of which has unused bits.
	last := token[len(token)-1]
	next := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", last) + 1
	wantCode(t, verify(token[:len(token)-1]+string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[next])), CodeTokenMalformed)
}

func TestTokenHeadersThatAreRefused(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	for name, header := range map[string]map[string]any{
		"crit":       {"alg": "RS256", "typ": "at+jwt", "kid": "k1", "crit": []string{"b64"}},
		"crit null":  {"alg": "RS256", "typ": "at+jwt", "kid": "k1", "crit": nil},
		"kid number": {"alg": "RS256", "typ": "at+jwt", "kid": 1},
	} {
		_, err := client.VerifyAccessToken(context.Background(), signWith(header, s.claims()), testChecks)
		if ErrorCode(err) != CodeTokenMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClaimsThatAreRefused(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	for name, test := range map[string]struct {
		value any
		code  string
	}{
		"exp":       {"9999999999", CodeTokenMalformed},
		"nbf":       {s.time().Unix() + 31, CodeTokenNotYetValid},
		"client_id": {nil, CodeTokenMissingClaims},
		"cnf":       {map[string]any{"jkt": nil}, CodeTokenInvalidDPoPProof},
		"rkm_env":   {true, CodeEnvironmentMismatch},
		"m2m":       {"true", ""},
	} {
		claims := s.claims()
		claims[name] = test.value
		_, err := client.VerifyAccessToken(context.Background(), sign("k1", claims), testChecks)
		if ErrorCode(err) != test.code {
			t.Errorf("%s: %v, want %s", name, err, test.code)
		}
	}
}

func TestSignatureRules(t *testing.T) {
	const signed = "header.payload"
	digest := sha256.Sum256([]byte(signed))
	pss := parseKey(rsaJWK("k", "PS256", &testKey().PublicKey))
	for salt, want := range map[int]bool{32: true, 20: false, 0: false} {
		signature, err := rsa.SignPSS(rand.Reader, testKey(), crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: salt})
		if err != nil {
			t.Fatal(err)
		}
		if pss.verifies(signed, signature) != want {
			t.Errorf("a salt of %d bytes: %v", salt, !want)
		}
	}
	pkcs := parseKey(rsaJWK("k", "RS256", &testKey().PublicKey))
	signature := signRS256(signed)
	if !pkcs.verifies(signed, signature) || pss.verifies(signed, signature) || pkcs.verifies(signed, signature[1:]) ||
		pkcs.verifies(signed, append([]byte{0}, signature...)) {
		t.Error("RS256")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := key.PublicKey.Bytes()
	jwk := map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256", "x": b64(point[1:33]), "y": b64(point[33:])}
	ec := parseKey(jwk)
	r, v, _ := ecdsa.Sign(rand.Reader, key, digest[:])
	raw := append(r.FillBytes(make([]byte, 32)), v.FillBytes(make([]byte, 32))...)
	der, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if !ec.verifies(signed, raw) || ec.verifies(signed, der) || ec.verifies(signed, make([]byte, 64)) ||
		ec.verifies(signed, slices.Insert(slices.Clone(raw), 32, 0)) || ec.verifies(signed, nil) {
		t.Error("ES256")
	}
	jwk["y"] = b64(make([]byte, 32))
	if parseKey(jwk) != nil {
		t.Error("a point that is not on the curve is a key")
	}
}

func TestWeakRSAKeysAreNotUsed(t *testing.T) {
	n := testKey().N
	for name, key := range map[string]*rsa.PublicKey{
		"exponent 3":     {N: n, E: 3},
		"even exponent":  {N: n, E: 65538},
		"even modulus":   {N: new(big.Int).Add(n, big.NewInt(1)), E: 65537},
		"2047 bits":      {N: new(big.Int).SetBit(new(big.Int).Rsh(n, 1), 0, 1), E: 65537},
		"over 8192 bits": {N: new(big.Int).SetBit(new(big.Int).Lsh(n, 6145), 0, 1), E: 65537},
	} {
		if parseKey(rsaJWK("k", "RS256", key)) != nil {
			t.Errorf("%s is usable", name)
		}
	}
	jwk := rsaJWK("k", "RS256", &testKey().PublicKey)
	jwk["use"] = "enc"
	if parseKey(jwk) != nil {
		t.Error("an encryption key is usable")
	}
	jwk["use"] = nil
	if parseKey(jwk) == nil {
		t.Error("a key with a null use is not usable")
	}
}

func TestAKeyWithAMemberThatIsNotBase64URLIsNotUsed(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := key.PublicKey.Bytes()
	for _, jwk := range []map[string]any{
		rsaJWK("k", "RS256", &testKey().PublicKey),
		{"kty": "EC", "crv": "P-256", "alg": "ES256", "x": b64(point[1:33]), "y": b64(point[33:])},
	} {
		if parseKey(jwk) == nil {
			t.Fatal("the key itself is not usable")
		}
		for _, name := range []string{"n", "e", "x", "y"} {
			value, present := jwk[name]
			if !present {
				continue
			}
			for _, suffix := range []string{"!!", "=", "\n"} {
				jwk[name] = value.(string) + suffix
				if parseKey(jwk) != nil {
					t.Errorf("%s followed by %q is usable", name, suffix)
				}
			}
			jwk[name] = value
		}
	}
}

// ── callback, URLs ───────────────────────────────────────────────────────────────────────────────────────────────

func TestACallbackThatRepeatsAParameterIsRefused(t *testing.T) {
	client := newIssuer().client(t)
	for _, name := range []string{"code", "state", "iss"} {
		query := url.Values{"code": {"c"}, "state": {"s"}, "iss": {testIssuer}}
		query.Add(name, query.Get(name))
		_, err := client.ValidateCallback(context.Background(), query, "s")
		wantCode(t, err, CodeInvalidRequest)
	}
	_, err := client.ValidateCallback(context.Background(), url.Values{"code": {"c"}, "iss": {testIssuer}}, "")
	wantCode(t, err, CodeStateMismatch)
}

func TestRedirectShapes(t *testing.T) {
	for uri, allowed := range map[string]bool{
		"https://a.test/cb": true, "https://a.test": true, "http://[::1]:8080/cb": true, "http://localhost/cb": true,
		"com.example.app:/cb": true, "com.example.app://cb": true, "COM.example.app:/cb": true, "com.applesauce:/cb": true,
		"": false, "http://a.test/cb": false, "https:///cb": false, "https://u@a.test/cb": false, "https://a.test/#f": false,
		"https://*.a.test/cb": false, "https://a.test/c b": false, "app:/cb": false, "com.example.app:": false,
		"com.example.app:/": false, "com.apple.x:/cb": false, "ms-x.y:/cb": false, "javascript:alert(1)": false,
		"1a.b:/cb": false, "a.test/cb": false, "https://a.test/\u0085": false,
	} {
		if reason := redirectShapeError(uri); (reason == "") != allowed {
			t.Errorf("%q: %q", uri, reason)
		}
	}
}

func TestHeaderValues(t *testing.T) {
	now := time.Unix(1798761600, 500_000_000)
	for value, want := range map[string]time.Duration{
		"": 0, "7": 7 * time.Second, " 0 ": 0, "121": maxRetryAfter, "99999999999999999999": maxRetryAfter, "-1": 0, "x": 0,
		now.UTC().Add(9500 * time.Millisecond).Format(http.TimeFormat): 10 * time.Second,
		now.UTC().Add(-time.Hour).Format(http.TimeFormat):              0,
	} {
		if got := retryAfter(value, now); got != want {
			t.Errorf("Retry-After %q: %v, want %v", value, got, want)
		}
	}
	for value, want := range map[string]time.Duration{
		"public, Max-Age = 60": time.Minute, "max-age=99999999999": keysMaxAge, "s-maxage=5": -1, "max-age=x": -1, "no-store": -1,
	} {
		got, ok := maxAge(http.Header{"Cache-Control": {value}})
		if !ok {
			got = -1
		}
		if got != want {
			t.Errorf("Cache-Control %q: %v, want %v", value, got, want)
		}
	}
}

// ── the real transport ───────────────────────────────────────────────────────────────────────────────────────────

// server is a TLS issuer whose token endpoint is token.
func server(t *testing.T, token http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	s := httptest.NewUnstartedServer(mux)
	s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	s.StartTLS()
	t.Cleanup(s.Close)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": s.URL, "authorization_endpoint": s.URL + "/authorize",
			"token_endpoint": s.URL + "/token", "revocation_endpoint": s.URL + "/revoke", "jwks_uri": s.URL + "/jwks",
			"response_types_supported": []string{"code"}})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{rsaJWK("k1", "RS256", &testKey().PublicKey)}})
	})
	mux.HandleFunc("/token", token)
	return s
}

func serverClient(t *testing.T, s *httptest.Server) *Client {
	t.Helper()
	client, err := New(Config{Issuer: s.URL, ClientID: "c", HTTPClient: s.Client(), Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestARedirectIsNeverFollowed(t *testing.T) {
	var followed atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Store(true) }))
	defer other.Close()
	s := server(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	own := s.Client()
	client := serverClient(t, s)
	_, err := client.RefreshToken(context.Background(), "rt1", "")
	wantCode(t, err, CodeServerError)
	if followed.Load() {
		t.Error("the redirect was followed")
	}
	if own.CheckRedirect != nil {
		t.Error("the caller's client was changed")
	}
}

func TestALostAnswerIsRetriedOnce(t *testing.T) {
	for _, recovers := range []bool{true, false} {
		t.Run(fmt.Sprint(recovers), func(t *testing.T) {
			var requests atomic.Int32
			s := server(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if requests.Add(1) == 1 || !recovers {
					panic(http.ErrAbortHandler) // closes the connection without an answer
				}
				_, _ = io.WriteString(w, `{"access_token":"at","token_type":"Bearer","refresh_token":"rt2"}`)
			})
			tokens, err := serverClient(t, s).RefreshToken(context.Background(), "rt1", "")
			if recovers && (err != nil || tokens.RefreshToken != "rt2") {
				t.Fatal(tokens, err)
			}
			if !recovers {
				wantCode(t, err, CodeRefreshOutcomeUnknown)
			}
			if requests.Load() != 2 {
				t.Errorf("%d requests", requests.Load())
			}
		})
	}
}

func TestATooLargeAnswerIsALostOne(t *testing.T) {
	s := server(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxBodyBytes+1))
	})
	_, err := serverClient(t, s).RefreshToken(context.Background(), "rt1", "")
	wantCode(t, err, CodeRefreshOutcomeUnknown)
}

func TestARequestThatWasNotSentKeepsTheToken(t *testing.T) {
	s := server(t, func(http.ResponseWriter, *http.Request) { t.Error("a request arrived") })
	// The certificate is not one the built-in client trusts: the handshake fails.
	client := serverClient(t, s)
	if _, err := client.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	trusted := client.http
	client.http = newTransport(nil)
	_, err := client.RefreshToken(context.Background(), "rt1", "")
	wantCode(t, err, CodeNetworkError)
	var untrusted *tls.CertificateVerificationError
	if !errors.As(err, &untrusted) {
		t.Errorf("the reason is lost: %v", err)
	}
	// Nothing listens any more: the connection is refused.
	client.http = trusted
	s.Close()
	_, err = client.RefreshToken(context.Background(), "rt1", "")
	wantCode(t, err, CodeNetworkError)
	// The same failure of a transport the client cannot see into is a lost answer.
	inner := trusted.client.Transport
	client.http = newTransport(&http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		return inner.RoundTrip(r)
	})})
	_, err = client.RefreshToken(context.Background(), "rt1", "")
	wantCode(t, err, CodeRefreshOutcomeUnknown)
}

func TestAnotherProtocolOfAnHTTPTransportIsALostAnswer(t *testing.T) {
	s := newIssuer()
	s.token = func(url.Values) (*http.Response, error) { return nil, errors.New("sent, then lost") }
	// It hands every https request to the other round tripper, which reports no connection.
	transport := &http.Transport{}
	transport.RegisterProtocol("https", s)
	client := s.client(t)
	client.http = newTransport(&http.Client{Transport: transport})
	_, err := client.RefreshToken(context.Background(), "rt1", "")
	wantCode(t, err, CodeRefreshOutcomeUnknown)
	if got := s.count("token"); got != 2 {
		t.Errorf("%d requests", got)
	}
}

func TestADocumentHasToFitAndToArriveInTime(t *testing.T) {
	block := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-authorization-server/slow") {
			<-block
			return
		}
		_, _ = w.Write(make([]byte, maxBodyBytes+1))
	}))
	defer s.Close()
	defer close(block)
	for path, code := range map[string]string{"/large": CodeDiscoveryTooLarge, "/slow": CodeDiscoveryTimeout} {
		client, err := New(Config{Issuer: s.URL + path, Timeout: 300 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Discover(context.Background())
		wantCode(t, err, code)
	}
}

// An answer that keeps arriving byte by byte is never idle: only a limit on the whole request ends it.
func TestAnAnswerThatArrivesByteByByteEndsAtTheTimeLimit(t *testing.T) {
	dropped := make(chan struct{}, 8)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Length", "100000")
		for range 200 {
			_, err := w.Write([]byte(" "))
			if err == nil {
				err = http.NewResponseController(w).Flush()
			}
			if err != nil || r.Context().Err() != nil {
				dropped <- struct{}{}
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer s.Close()
	client, err := New(Config{Issuer: s.URL, ClientID: "c", Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]func() error{
		"discovery": func() error { _, err := client.Discover(context.Background()); return err },
		"token": func() error {
			_, notSent, err := client.post(context.Background(), s.URL+"/token", url.Values{}, client.timeout)
			if notSent {
				t.Error("a request that was answered counts as not sent")
			}
			return err
		},
	}
	for name, call := range calls {
		start := time.Now()
		if err := call(); err == nil {
			t.Errorf("%s: no error", name)
		}
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("%s: %s", name, took)
		}
		select {
		case <-dropped:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the connection stayed open", name)
		}
	}
}

// ── what is shown ────────────────────────────────────────────────────────────────────────────────────────────────

func TestNoValueShowsASecret(t *testing.T) {
	const secret = "s3cret"
	client, err := New(Config{Issuer: testIssuer, ClientID: "c", ClientSecret: secret})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{
		client, Config{Issuer: testIssuer, ClientSecret: secret}, &Config{Issuer: testIssuer, ClientSecret: secret},
		AuthorizationRequest{URL: "https://a.test/?state=" + secret, State: secret, Nonce: secret, CodeVerifier: secret},
		CodeExchange{Code: secret, CodeVerifier: secret, Nonce: secret},
		&Tokens{AccessToken: secret, RefreshToken: secret, IDToken: secret, IDTokenClaims: map[string]any{"sub": secret}},
		EndSessionParams{IDTokenHint: secret, State: secret},
		EndSessionRequest{URL: "https://a.test/?id_token_hint=" + secret, State: secret},
		AccessToken{UserID: "u1", Claims: map[string]any{"email": secret}},
	} {
		var log strings.Builder
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "value", value)
		shown := fmt.Sprintf("%v %+v %#v %s", value, value, value, value) + log.String()
		if strings.Contains(shown, secret) || !strings.Contains(shown, "rakomi.") {
			t.Errorf("%T: %s", value, shown)
		}
	}
}

func TestAnErrorOfTheCallersTransportIsNotQuoted(t *testing.T) {
	s := newIssuer()
	s.token = func(form url.Values) (*http.Response, error) {
		return nil, fmt.Errorf("sent %s: %w", form.Encode(), ErrNotSent)
	}
	client := s.client(t)
	exchange := func() error {
		_, err := client.ExchangeCode(context.Background(), CodeExchange{Code: "s3cret", CodeVerifier: "s3cret", Nonce: "n",
			RedirectURI: "https://a.test/cb"})
		wantCode(t, err, CodeNetworkError)
		for cause := err; cause != nil; cause = errors.Unwrap(cause) {
			if strings.Contains(cause.Error(), "s3cret") {
				t.Errorf("shown: %v", cause)
			}
		}
		return err
	}
	if err := exchange(); !errors.Is(err, ErrNotSent) {
		t.Error("the cause is lost")
	}
	s.token = func(form url.Values) (*http.Response, error) { return nil, errors.New("sent " + form.Encode()) }
	_ = exchange()
	// Nor is one of another protocol that an *http.Transport hands the request to.
	transport := &http.Transport{}
	transport.RegisterProtocol("https", s)
	client.http = newTransport(&http.Client{Transport: transport})
	_ = exchange()
}

// ── middleware ───────────────────────────────────────────────────────────────────────────────────────────────────

func TestRequireAccessToken(t *testing.T) {
	s := newIssuer()
	client := s.client(t)
	if _, err := client.RequireAccessToken(AccessTokenChecks{}); ErrorCode(err) != CodeMissingPin {
		t.Fatalf("got %v", err)
	}
	protect, err := client.RequireAccessToken(testChecks)
	if err != nil {
		t.Fatal(err)
	}
	handler := protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := AccessTokenFromContext(r.Context())
		if !ok {
			t.Error("no token in the context")
		}
		_, _ = io.WriteString(w, token.UserID)
	}))
	good := sign("k1", s.claims())
	other := s.claims()
	other["aud"] = "https://other.test"
	for name, test := range map[string]struct {
		headers   []string
		status    int
		challenge string
	}{
		"good":        {[]string{"Bearer " + good}, 200, ""},
		"lower case":  {[]string{"bearer " + good}, 200, ""},
		"none":        {nil, 401, "Bearer"},
		"basic":       {[]string{"Basic YTpi"}, 401, "Bearer"},
		"dpop":        {[]string{"DPoP " + good}, 401, "Bearer"},
		"refused":     {[]string{"Bearer " + sign("k1", other)}, 401, `Bearer error="invalid_token"`},
		"no token":    {[]string{"Bearer "}, 400, `Bearer error="invalid_request"`},
		"two headers": {[]string{"Bearer " + good, "Bearer " + good}, 400, `Bearer error="invalid_request"`},
		"two tokens":  {[]string{"Bearer " + good + ", Bearer x"}, 400, `Bearer error="invalid_request"`},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, value := range test.headers {
				r.Header.Add("Authorization", value)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != test.status || w.Header().Get("WWW-Authenticate") != test.challenge {
				t.Errorf("got %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
			}
			if (w.Body.String() == "u1") != (test.status == 200) {
				t.Errorf("body %q", w.Body)
			}
		})
	}
	t.Run("keys cannot be read", func(t *testing.T) {
		s := newIssuer()
		s.down = true
		protect, _ := s.client(t).RequireAccessToken(testChecks)
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Bearer "+good)
		w := httptest.NewRecorder()
		protect(handler).ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("got %d", w.Code)
		}
	})
	if _, ok := AccessTokenFromContext(context.Background()); ok {
		t.Error("a token out of nowhere")
	}
}

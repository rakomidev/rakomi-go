package rakomi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rakomidev/rakomi-go"
)

// The shared conformance vectors of the Rakomi server-side SDKs, synced from their source and never edited here.
const vectorDir = "conformance/v1"

type object = map[string]any

func readVector(t *testing.T, name string) object {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	var value object
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return value
}

func list(value any) []any { items, _ := value.([]any); return items }

func str(value any) string { s, _ := value.(string); return s }

// script answers the requests of the discovery fixture any number of times, and every other request with the next
// exchange after checking it.
type script struct {
	sync.Mutex
	fixture, exchanges []any
	now                float64
	failures           []string
}

func (s *script) time() time.Time {
	s.Lock()
	defer s.Unlock()
	return time.UnixMilli(int64(s.now * 1000))
}

func (s *script) RoundTrip(r *http.Request) (*http.Response, error) {
	s.Lock()
	defer s.Unlock()
	for _, exchange := range s.fixture {
		want := exchange.(object)["request"].(object)
		if want["method"] == r.Method && want["url"] == r.URL.String() {
			return respond(r, exchange.(object)["response"].(object)), nil
		}
	}
	if len(s.exchanges) == 0 {
		s.failures = append(s.failures, "unexpected "+r.Method+" "+r.URL.String())
		return nil, errors.New("unexpected request")
	}
	exchange := s.exchanges[0].(object)
	s.exchanges = s.exchanges[1:]
	s.check(exchange["request"].(object), r)
	response := exchange["response"].(object)
	if delay, ok := response["delay_seconds"].(float64); ok {
		s.now += delay
	}
	if response["not_sent"] == true {
		return nil, fmt.Errorf("no route: %w", rakomi.ErrNotSent)
	}
	if response["network_error"] == true {
		return nil, errors.New("no answer")
	}
	return respond(r, response), nil
}

func respond(r *http.Request, scripted object) *http.Response {
	var body []byte
	switch value := scripted["body"].(type) {
	case nil:
	case string:
		body = []byte(value)
	default:
		body, _ = json.Marshal(value)
	}
	header := http.Header{}
	headers, _ := scripted["headers"].(object)
	for name, value := range headers {
		header.Set(name, str(value))
	}
	return &http.Response{StatusCode: int(scripted["status"].(float64)), Header: header, Request: r,
		Body: io.NopCloser(bytes.NewReader(body))}
}

func (s *script) check(want object, r *http.Request) {
	fail := func(format string, args ...any) { s.failures = append(s.failures, fmt.Sprintf(format, args...)) }
	for field := range want {
		if !slices.Contains([]string{"method", "url", "headers", "headers_absent", "form", "form_absent"}, field) {
			fail("unknown request field %s", field)
		}
	}
	if want["method"] != r.Method || want["url"] != r.URL.String() {
		fail("got %s %s, want %v %v", r.Method, r.URL, want["method"], want["url"])
	}
	var form url.Values
	if r.Body != nil {
		body, _ := io.ReadAll(r.Body)
		form, _ = url.ParseQuery(string(body))
	}
	headers, _ := want["headers"].(object)
	for name, value := range headers {
		if got := r.Header.Values(name); len(got) != 1 || got[0] != value {
			fail("header %s: %q", name, got)
		}
	}
	for _, name := range list(want["headers_absent"]) {
		if r.Header.Values(str(name)) != nil {
			fail("header %v must be absent", name)
		}
	}
	fields, _ := want["form"].(object)
	for name, value := range fields {
		if got := form[name]; len(got) != 1 || got[0] != value {
			fail("form %s: %q", name, got)
		}
	}
	for _, name := range list(want["form_absent"]) {
		if form.Has(str(name)) {
			fail("form %v must be absent", name)
		}
	}
}

func onlyKnown(t *testing.T, input object, names ...string) {
	t.Helper()
	for name := range input {
		if !slices.Contains(names, name) {
			t.Fatalf("unknown member %s", name)
		}
	}
}

func newVectorClient(t *testing.T, config object, s *script) (*rakomi.Client, error) {
	onlyKnown(t, config, "issuer", "client_id", "client_secret", "client_auth_method", "clock_tolerance")
	tolerance, given := config["clock_tolerance"].(float64)
	if given && tolerance == 0 {
		tolerance = -1
	}
	return rakomi.New(rakomi.Config{
		Issuer:         str(config["issuer"]),
		ClientID:       str(config["client_id"]),
		ClientSecret:   str(config["client_secret"]),
		AuthMethod:     rakomi.AuthMethod(str(config["client_auth_method"])),
		HTTPClient:     &http.Client{Transport: s},
		Clock:          s.time,
		ClockTolerance: time.Duration(tolerance * float64(time.Second)),
		Logger:         slog.New(slog.DiscardHandler),
	})
}

// optional is a string as the vectors write it: absent when empty.
func optional(result object, name, value string) {
	if value != "" {
		result[name] = value
	}
}

func tokensResult(tokens *rakomi.Tokens, err error) (object, error) {
	if err != nil {
		return nil, err
	}
	result := object{"access_token": tokens.AccessToken, "token_type": tokens.TokenType}
	if tokens.ExpiresIn != 0 {
		result["expires_in"] = tokens.ExpiresIn.Seconds()
	}
	optional(result, "refresh_token", tokens.RefreshToken)
	optional(result, "id_token", tokens.IDToken)
	optional(result, "scope", tokens.Scope)
	if tokens.IDTokenClaims != nil {
		result["id_token_claims"] = tokens.IDTokenClaims
	}
	return result, nil
}

// runOperation runs one operation; one that this runner does not know, or an unknown input, fails the run.
func runOperation(t *testing.T, client *rakomi.Client, operation string, input object) (object, error) {
	ctx := context.Background()
	switch operation {
	case "new_client":
		onlyKnown(t, input)
		return object{}, nil
	case "discover":
		onlyKnown(t, input)
		d, err := client.Discover(ctx)
		if err != nil {
			return nil, err
		}
		result := object{
			"authorization_response_iss_parameter_supported": d.AuthorizationResponseIssParameterSupported,
		}
		for name, value := range map[string]string{
			"issuer": d.Issuer, "authorization_endpoint": d.AuthorizationEndpoint, "token_endpoint": d.TokenEndpoint,
			"revocation_endpoint": d.RevocationEndpoint, "end_session_endpoint": d.EndSessionEndpoint,
			"jwks_uri": d.JWKSURI, "userinfo_endpoint": d.UserinfoEndpoint,
		} {
			optional(result, name, value)
		}
		if d.CodeChallengeMethodsSupported != nil {
			methods := []any{}
			for _, method := range d.CodeChallengeMethodsSupported {
				methods = append(methods, method)
			}
			result["code_challenge_methods_supported"] = methods
		}
		return result, nil
	case "build_authorization_request":
		onlyKnown(t, input, "redirect_uri", "scope", "extra")
		extra := map[string]string{}
		given, _ := input["extra"].(object)
		for name, value := range given {
			extra[name] = str(value)
		}
		r, err := client.BuildAuthorizationRequest(ctx, rakomi.AuthorizationParams{
			RedirectURI: str(input["redirect_uri"]), Scope: str(input["scope"]), Extra: extra})
		if err != nil {
			return nil, err
		}
		return object{"url": r.URL, "state": r.State, "nonce": r.Nonce, "code_verifier": r.CodeVerifier}, nil
	case "validate_callback":
		onlyKnown(t, input, "query", "expected_state")
		query := url.Values{}
		for name, value := range input["query"].(object) {
			query.Set(name, str(value))
		}
		code, err := client.ValidateCallback(ctx, query, str(input["expected_state"]))
		return object{"code": code}, err
	case "exchange_code":
		onlyKnown(t, input, "code", "code_verifier", "redirect_uri", "nonce")
		return tokensResult(client.ExchangeCode(ctx, rakomi.CodeExchange{Code: str(input["code"]),
			CodeVerifier: str(input["code_verifier"]), RedirectURI: str(input["redirect_uri"]), Nonce: str(input["nonce"])}))
	case "refresh_token":
		onlyKnown(t, input, "refresh_token", "scope")
		return tokensResult(client.RefreshToken(ctx, str(input["refresh_token"]), str(input["scope"])))
	case "revoke_token":
		onlyKnown(t, input, "token", "token_type_hint")
		return object{}, client.RevokeToken(ctx, str(input["token"]), rakomi.TokenTypeHint(str(input["token_type_hint"])))
	case "build_end_session_url":
		onlyKnown(t, input, "id_token_hint", "post_logout_redirect_uri", "state", "ui_locales")
		r, err := client.BuildEndSessionURL(ctx, rakomi.EndSessionParams{IDTokenHint: str(input["id_token_hint"]),
			PostLogoutRedirectURI: str(input["post_logout_redirect_uri"]), State: str(input["state"]),
			UILocales: str(input["ui_locales"])})
		if err != nil {
			return nil, err
		}
		return object{"url": r.URL, "state": r.State}, nil
	case "verify_access_token":
		onlyKnown(t, input, "token", "audience", "required_tenant_id", "required_client_id")
		token, err := client.VerifyAccessToken(ctx, str(input["token"]), rakomi.AccessTokenChecks{
			Audience: str(input["audience"]), RequiredTenantID: str(input["required_tenant_id"]),
			RequiredClientID: str(input["required_client_id"])})
		if err != nil {
			return nil, err
		}
		result := object{"claims": token.Claims, "is_m2m": token.IsM2M, "is_anonymous": token.IsAnonymous}
		optional(result, "client_id", token.ClientID)
		optional(result, "user_id", token.UserID)
		return result, nil
	}
	t.Fatalf("unknown operation %s", operation)
	return nil, nil
}

// match checks a value against what a vector expects; got is nil when there is none.
func match(t *testing.T, label string, want, got any, result object) {
	t.Helper()
	members, isObject := want.(object)
	if !isObject {
		if !reflect.DeepEqual(want, got) {
			t.Errorf("%s: got %v, want %v", label, got, want)
		}
		return
	}
	for kind, argument := range members {
		if len(members) != 1 || !strings.HasPrefix(kind, "$") {
			break
		}
		ok := false
		switch kind {
		case "$pattern":
			ok = regexp.MustCompile(str(argument)).MatchString(str(got))
		case "$s256":
			digest := sha256.Sum256([]byte(str(result[str(argument)])))
			ok = got == base64.RawURLEncoding.EncodeToString(digest[:])
		case "$result":
			ok = got != nil && got == result[str(argument)]
		case "$absent":
			ok = got == nil
		default:
			t.Fatalf("%s: unknown matcher %s", label, kind)
		}
		if !ok {
			t.Errorf("%s: got %v, want %v", label, got, want)
		}
		return
	}
	object, _ := got.(object)
	for name, member := range members {
		match(t, label+"."+name, member, object[name], result)
	}
}

func matchURL(t *testing.T, want, result object) {
	onlyKnown(t, want, "base", "params", "params_exact")
	base, query, _ := strings.Cut(str(result["url"]), "?")
	if base != want["base"] {
		t.Errorf("url base %s", base)
	}
	params, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	wanted := want["params"].(object)
	for name, member := range wanted {
		if len(params[name]) != 1 {
			t.Errorf("url %s: %q", name, params[name])
			continue
		}
		match(t, "url "+name, member, params.Get(name), result)
	}
	if want["params_exact"] == true && len(params) != len(wanted) {
		t.Errorf("url parameters %v", params)
	}
}

func matchError(t *testing.T, want object, err error) {
	var got *rakomi.Error
	if !errors.As(err, &got) {
		t.Fatalf("got %v, want %v", err, want)
	}
	fields := object{"code": got.Code, "status": nil, "error": nil, "error_description": nil, "request_id": nil,
		"retry_after_seconds": nil}
	if got.Status != 0 {
		fields["status"] = float64(got.Status)
	}
	optional(fields, "error", got.OAuthError)
	optional(fields, "error_description", got.OAuthErrorDescription)
	optional(fields, "request_id", got.RequestID)
	if got.RetryAfter != 0 {
		fields["retry_after_seconds"] = got.RetryAfter.Seconds()
	}
	for name, value := range want {
		if name == "message_excludes" {
			for _, excluded := range list(value) {
				for cause := err; cause != nil; cause = errors.Unwrap(cause) {
					if strings.Contains(cause.Error(), str(excluded)) {
						t.Errorf("the error shows %v", excluded)
					}
				}
			}
			continue
		}
		field, known := fields[name]
		if !known {
			t.Fatalf("unknown error field %s", name)
		}
		if !reflect.DeepEqual(field, value) {
			t.Errorf("error %s: got %v, want %v (%v)", name, field, value, err)
		}
	}
}

func TestConformance(t *testing.T) {
	files := list(readVector(t, "manifest.json")["files"])
	if len(files) < 200 {
		t.Fatalf("the manifest lists only %d vectors", len(files))
	}
	for _, file := range files {
		t.Run(str(file), func(t *testing.T) {
			vector := readVector(t, str(file))
			s := &script{exchanges: list(vector["exchanges"]), now: vector["now"].(float64)}
			if fixture := str(vector["discovery"]); fixture != "" {
				s.fixture = list(readVector(t, fixture)["exchanges"])
			}
			client, err := newVectorClient(t, vector["config"].(object), s)
			var result object
			if err == nil {
				result, err = runOperation(t, client, str(vector["operation"]), vector["input"].(object))
			}
			for _, failure := range s.failures {
				t.Error(failure)
			}
			if len(s.exchanges) > 0 {
				t.Errorf("%d exchanges never requested", len(s.exchanges))
			}
			want := vector["expect"].(object)
			onlyKnown(t, want, "error", "result", "url")
			if wanted, isError := want["error"].(object); isError {
				matchError(t, wanted, err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if wanted, ok := want["result"]; ok {
				match(t, "result", wanted, result, result)
			}
			if wanted, ok := want["url"].(object); ok {
				matchURL(t, wanted, result)
			}
		})
	}
}

func TestManifestNamesEveryFile(t *testing.T) {
	manifest := readVector(t, "manifest.json")
	listed := []string{"manifest.json"}
	for _, field := range []string{"files", "fixtures", "data"} {
		for _, name := range list(manifest[field]) {
			listed = append(listed, str(name))
		}
	}
	var found []string
	err := filepath.WalkDir(vectorDir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			name, _ := filepath.Rel(vectorDir, path)
			found = append(found, filepath.ToSlash(name))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(listed)
	slices.Sort(found)
	if !slices.Equal(listed, found) {
		t.Errorf("the manifest lists %d files, %d are there", len(listed), len(found))
	}
}

package rakomi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	discoveryMaxAge = 300 * time.Second
	// keysMaxAge is the longest time a key set is used, whatever its max-age.
	keysMaxAge = 3600 * time.Second
	// keysMinAge is the shortest: a key set with max-age=0 is not read again for every token.
	keysMinAge = 5 * time.Second
	// keysRefreshAge is the age at which a key set that is still usable is read again.
	keysRefreshAge = 300 * time.Second
	// keysRefreshPause is the shortest time between two reads of the keys while the ones kept are usable.
	keysRefreshPause = 30 * time.Second
	// failurePause is how long a failed read answers every call that needs its document.
	failurePause = 5 * time.Second
)

// Discovery is what an issuer publishes about itself (RFC 8414, section 2; OpenID Connect Discovery 1.0, section 3).
type Discovery struct {
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURI               string
	// RevocationEndpoint, EndSessionEndpoint and UserinfoEndpoint are "" when the issuer publishes none.
	RevocationEndpoint string
	EndSessionEndpoint string
	UserinfoEndpoint   string
	// AuthorizationResponseIssParameterSupported reports that the issuer sends iss with every authorization response
	// (RFC 9207).
	AuthorizationResponseIssParameterSupported bool
	// CodeChallengeMethodsSupported is nil when the issuer does not publish it.
	CodeChallengeMethodsSupported []string
}

// discovered is a discovery document with the keys read after it.
type discovered struct {
	Discovery
	keys *keySet
}

// Discover returns the issuer's metadata: RFC 8414, else OpenID Connect discovery. It is kept for 300 seconds, and
// concurrent calls that need it share one read. After a failed read the issuer is asked again 5 seconds later at the
// earliest; until then every call gets that failure.
func (c *Client) Discover(ctx context.Context) (Discovery, error) {
	found, _, err := c.discover(ctx)
	if err != nil {
		return Discovery{}, err
	}
	discovery := found.Discovery
	discovery.CodeChallengeMethodsSupported = slices.Clone(discovery.CodeChallengeMethodsSupported)
	return discovery, nil
}

// discover returns the discovery kept, or a new one, and when it was read.
func (c *Client) discover(ctx context.Context) (*discovered, time.Time, error) {
	d := &c.discovery
	d.Lock()
	now := c.monotonic()
	if d.value != nil && now.Sub(d.readAt) < discoveryMaxAge {
		defer d.Unlock()
		return d.value, d.readAt, nil
	}
	if d.current == nil {
		if err := d.recentFailure(now); err != nil {
			d.Unlock()
			return nil, time.Time{}, err
		}
	}
	reading := d.join(ctx, c.monotonic, func(ctx context.Context) (*discovered, time.Time, error) {
		ctx, cancel := context.WithTimeout(ctx, c.timeout)
		defer cancel()
		found, err := c.readDiscovery(ctx)
		return found, c.monotonic(), err
	})
	d.Unlock()
	found, err := reading.wait(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	d.Lock()
	defer d.Unlock()
	return found, d.readAt, nil
}

// readDiscovery reads the configuration from the first URL that serves one, then the keys it names. A document that
// cannot be fetched or read moves on to the next URL; one that is a JSON object has to pass every check.
func (c *Client) readDiscovery(ctx context.Context) (*discovered, error) {
	issuer := strings.TrimRight(c.issuer, "/")
	start := strings.Index(issuer, "://") + len("://")
	origin, path := issuer, ""
	if slash := strings.Index(issuer[start:], "/"); slash >= 0 {
		origin, path = issuer[:start+slash], issuer[start+slash:]
	}
	urls := []string{
		origin + "/.well-known/oauth-authorization-server" + path,
		issuer + "/.well-known/openid-configuration",
	}
	var last error
	for i, url := range urls {
		got, err := c.fetch(ctx, url, "discovery document")
		if err == nil {
			found, moveOn, err := parseDiscovery(c.issuer, got.body, i == 1)
			if err == nil {
				return c.withKeys(ctx, found)
			}
			if !moveOn {
				return nil, err
			}
			last = err
		} else if last == nil || !isNotFound(err) {
			last = err
		}
		// A deadline that passed while a request still answered is the timeout, not that answer's error.
		if ctx.Err() != nil {
			return nil, contextError(CodeDiscoveryFailed, ctx.Err())
		}
	}
	return nil, last
}

func isNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

func (c *Client) withKeys(ctx context.Context, found *discovered) (*discovered, error) {
	keys, err := c.fetchKeys(ctx, found.JWKSURI)
	if err != nil {
		if ctx.Err() != nil {
			return nil, contextError(CodeDiscoveryFailed, ctx.Err())
		}
		return nil, err
	}
	found.keys = keys
	return found, nil
}

// fetch reads a document that must be served with status 200.
func (c *Client) fetch(ctx context.Context, address, name string) (*answer, error) {
	got, err := c.http.get(ctx, address)
	switch {
	case errors.Is(err, errTooLarge):
		return nil, newError(CodeDiscoveryTooLarge, "the %s is larger than 1 MiB", name)
	case err != nil && ctx.Err() != nil:
		return nil, contextError(CodeDiscoveryFailed, ctx.Err())
	case err != nil:
		return nil, newError(CodeDiscoveryFailed, "the %s could not be fetched: %.200q", name, reason(err)).because(err)
	case got.status != http.StatusOK:
		failed := newError(CodeDiscoveryFailed, "the %s was answered with HTTP %d", name, got.status)
		failed.Status = got.status
		return nil, failed
	}
	return got, nil
}

// reason is why a request failed, without its URL.
func reason(err error) string {
	var failed *url.Error
	if errors.As(err, &failed) {
		err = failed.Err
	}
	return err.Error()
}

// Every configuration must carry the first; an OpenID Connect configuration the second as well.
var (
	requiredFields = []string{
		"authorization_endpoint", "token_endpoint", "jwks_uri", "response_types_supported",
	}
	requiredOpenIDFields = []string{"subject_types_supported", "id_token_signing_alg_values_supported"}
	stringLists          = []string{
		"response_types_supported", "subject_types_supported", "id_token_signing_alg_values_supported",
		"scopes_supported", "grant_types_supported", "response_modes_supported",
		"token_endpoint_auth_methods_supported", "code_challenge_methods_supported", "claims_supported",
	}
)

func invalidDocument(format string, args ...any) *Error {
	return newError(CodeDiscoveryInvalidDocument, format, args...)
}

// parseDiscovery checks a configuration published for issuer. moveOn: it is not a JSON object, so the next URL may
// serve one.
func parseDiscovery(issuer string, body []byte, openID bool) (_ *discovered, moveOn bool, _ error) {
	doc, err := parseObject(body, false)
	if err != nil {
		moveOn = !startsAsObject(body) || errors.Is(err, errNotObject) || errors.Is(err, errNotUTF8)
		return nil, moveOn, invalidDocument("the discovery document cannot be used: %v", err)
	}
	switch named, isString := doc["issuer"].(string); {
	case !isString:
		return nil, false, invalidDocument("the discovery document has no issuer")
	case named != issuer:
		return nil, false, newError(CodeDiscoveryIssuerMismatch,
			"the discovery document names the issuer %.80q, not the configured %.80q", named, issuer)
	}
	required := requiredFields
	if openID {
		required = slices.Concat(requiredFields, requiredOpenIDFields)
	}
	for _, field := range required {
		list, isList := doc[field].([]any)
		if doc[field] == nil || doc[field] == "" || isList && len(list) == 0 {
			return nil, false, invalidDocument("the discovery document has no %s", field)
		}
	}
	_, issuerHost, _ := splitURL(issuer)
	for name, value := range doc {
		if name != "jwks_uri" && !strings.HasSuffix(name, "_endpoint") {
			continue
		}
		address, _ := value.(string)
		scheme, host, ok := splitURL(address)
		if !ok || scheme != "https" && !(isLoopback(issuerHost) && isLoopback(host)) {
			return nil, false, invalidDocument("%.80q of the discovery document is not an https URL", name)
		}
		// The browser is sent to these two. Every other may get a credential, a code or a token.
		if name != "authorization_endpoint" && name != "end_session_endpoint" && !sameOrigin(address, issuer) {
			return nil, false, invalidDocument("%.80q of the discovery document is not on the issuer's origin", name)
		}
	}
	for _, name := range stringLists {
		if value, present := doc[name]; present {
			if _, ok := stringList(value); !ok {
				return nil, false, invalidDocument("%s of the discovery document is not a list of strings", name)
			}
		}
	}
	methods, _ := stringList(doc["code_challenge_methods_supported"])
	return &discovered{Discovery: Discovery{
		Issuer:                issuer,
		AuthorizationEndpoint: text(doc, "authorization_endpoint"),
		TokenEndpoint:         text(doc, "token_endpoint"),
		JWKSURI:               text(doc, "jwks_uri"),
		RevocationEndpoint:    text(doc, "revocation_endpoint"),
		EndSessionEndpoint:    text(doc, "end_session_endpoint"),
		UserinfoEndpoint:      text(doc, "userinfo_endpoint"),
		AuthorizationResponseIssParameterSupported: doc["authorization_response_iss_parameter_supported"] == true,
		CodeChallengeMethodsSupported:              methods,
	}}, false, nil
}

func stringList(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	list := make([]string, len(items))
	for i, item := range items {
		if list[i], ok = item.(string); !ok {
			return nil, false
		}
	}
	return list, true
}

// ── keys ─────────────────────────────────────────────────────────────────────────────────────────────────────────

// keySet is a JSON Web Key Set with the rules of its use.
type keySet struct {
	uri    string
	maxAge time.Duration
	// byID holds the usable keys: the first key of each kid, when it is one.
	byID map[string]*verifyingKey
	// epoch: once in the past, tokens issued before it are revoked. 0 when the issuer publishes none.
	epoch float64
}

// privateMembers carry private or secret key material (RFC 7518, sections 6.3.2 and 6.4).
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

func parseKeys(body []byte) (*keySet, error) {
	doc, err := parseObject(body, true)
	if err != nil {
		return nil, invalidDocument("the key set cannot be used: %v", err)
	}
	list, _ := doc["keys"].([]any)
	if len(list) == 0 {
		return nil, invalidDocument("the key set holds no keys")
	}
	set := &keySet{maxAge: keysMaxAge, byID: make(map[string]*verifyingKey)}
	for _, item := range list {
		jwk, _ := item.(map[string]any)
		if _, ok := jwk["kty"].(string); !ok {
			return nil, invalidDocument("a key of the key set has no kty")
		}
		for _, member := range privateMembers {
			if _, present := jwk[member]; present {
				return nil, invalidDocument("a key of the key set carries the private member %s", member)
			}
		}
		id, isString := jwk["kid"].(string)
		if _, seen := set.byID[id]; !isString || seen {
			continue
		}
		set.byID[id] = parseKey(jwk)
	}
	if number, ok := doc["revocation_epoch"].(json.Number); ok {
		if epoch, err := number.Int64(); err == nil && epoch > 0 {
			set.epoch = float64(epoch)
		}
	}
	return set, nil
}

func (c *Client) fetchKeys(ctx context.Context, uri string) (*keySet, error) {
	got, err := c.fetch(ctx, uri, "key set")
	if err != nil {
		return nil, err
	}
	set, err := parseKeys(got.body)
	if err != nil {
		return nil, err
	}
	set.uri = uri
	if age, ok := maxAge(got.header); ok {
		set.maxAge = min(max(age, keysMinAge), keysMaxAge)
	}
	return set, nil
}

// keysFailed is a key set that could not be read, as verification reports it. A discovery/ code would tell the caller
// of a refresh that nothing was sent.
func keysFailed(err error) *Error {
	failed := newError(CodeJWKSFetchFailed, "the issuer's keys could not be read: %s", ErrorCode(err))
	return failed.because(err)
}

// usableKeys returns the keys kept while their max-age has not passed. The caller holds the lock.
func (c *Client) usableKeys(now time.Time) *keySet {
	if d := &c.keys; d.value != nil && now.Sub(d.readAt) < d.value.maxAge {
		return d.value
	}
	return nil
}

// readAgain reads the keys from the URL known.
func (c *Client) readAgain(uri string) func(context.Context) (*keySet, time.Time, error) {
	return func(ctx context.Context) (*keySet, time.Time, error) {
		ctx, cancel := context.WithTimeout(ctx, c.timeout)
		defer cancel()
		set, err := c.fetchKeys(ctx, uri)
		if err != nil {
			return nil, time.Time{}, keysFailed(err)
		}
		return set, c.monotonic(), nil
	}
}

// readFirst reads the keys when none are usable: those of the discovery when it is newer than the last read.
func (c *Client) readFirst(ctx context.Context) (*keySet, time.Time, error) {
	found, at, err := c.discover(ctx)
	if err != nil {
		return nil, time.Time{}, keysFailed(err)
	}
	c.keys.Lock()
	last := c.keys.lastRead()
	c.keys.Unlock()
	if (last.IsZero() || last.Before(at)) && c.monotonic().Sub(at) < found.keys.maxAge {
		return found.keys, at, nil
	}
	return c.readAgain(found.JWKSURI)(ctx)
}

// currentKeys returns usable keys. From keysRefreshAge on, one caller at a time reads them again; the others, and that
// one when the read fails, use the keys kept.
func (c *Client) currentKeys(ctx context.Context) (*keySet, error) {
	d := &c.keys
	d.Lock()
	now := c.monotonic()
	kept := c.usableKeys(now)
	if kept != nil {
		if d.current != nil || now.Sub(d.readAt) < keysRefreshAge || now.Sub(d.lastRead()) < keysRefreshPause {
			d.Unlock()
			return kept, nil
		}
		reading := d.join(ctx, c.monotonic, c.readAgain(kept.uri))
		d.Unlock()
		fresh, err := reading.wait(ctx)
		if err != nil && ctx.Err() == nil {
			c.warn(ctx, "rakomi: the issuer's keys could not be read again; the ones kept are used until their max-age has passed", ErrorCode(errors.Unwrap(err)))
			return kept, nil
		}
		return fresh, err
	}
	if d.current == nil {
		if err := d.recentFailure(now); err != nil {
			d.Unlock()
			return nil, err
		}
	}
	reading := d.join(ctx, c.monotonic, c.readFirst)
	d.Unlock()
	return reading.wait(ctx)
}

// keyFor returns the usable key with this kid, and the key set it is in. For an unknown kid the keys are read again, at
// most once per keysRefreshPause; while the last read is a failed one, the kid may be a new key's, and that failure is
// the error.
func (c *Client) keyFor(ctx context.Context, kid string) (*verifyingKey, *keySet, error) {
	set, err := c.currentKeys(ctx)
	if err != nil {
		return nil, nil, asKeysFailed(err)
	}
	if key := set.byID[kid]; key != nil {
		return key, set, nil
	}
	d := &c.keys
	d.Lock()
	var again *reading[*keySet]
	if d.current != nil || c.monotonic().Sub(d.lastRead()) >= keysRefreshPause {
		again = d.join(ctx, c.monotonic, c.readAgain(set.uri))
	}
	d.Unlock()
	if again != nil {
		if _, err := again.wait(ctx); err != nil {
			return nil, nil, asKeysFailed(err)
		}
	}
	d.Lock()
	defer d.Unlock()
	if set = c.usableKeys(c.monotonic()); set != nil {
		if key := set.byID[kid]; key != nil {
			return key, set, nil
		}
	}
	if d.failure != nil {
		return nil, nil, asKeysFailed(d.failure)
	}
	return nil, nil, newError(CodeJWKSNoMatchingKey, "the issuer publishes no usable key with the token's kid")
}

func asKeysFailed(err error) error {
	if ErrorCode(err) == CodeJWKSFetchFailed {
		return err
	}
	return keysFailed(err)
}

package rakomi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Version is the version of this module.
const Version = "0.1.0"

const (
	defaultTimeout        = 10 * time.Second
	defaultClockTolerance = 30 * time.Second
	maxClockTolerance     = 120 * time.Second
)

// AuthMethod is how a client with a secret authenticates at the token and revocation endpoints (RFC 6749, section 2.3).
type AuthMethod string

const (
	// ClientSecretBasic sends an "Authorization: Basic" header. It is the default.
	ClientSecretBasic AuthMethod = "client_secret_basic"
	// ClientSecretPost sends client_id and client_secret in the body.
	ClientSecretPost AuthMethod = "client_secret_post"
)

// Config is what New builds a Client from. Only Issuer is always required.
type Config struct {
	// Issuer is the exact iss of the environment whose users sign in or whose tokens you accept, for example
	// "https://api.rakomi.com/t/tn_…". An https URL without user information, query or fragment (plain http only for
	// localhost, 127.0.0.1 or [::1]). It is never normalised, and there is no default.
	Issuer string
	// ClientID is the OAuth client. Every operation but Discover and VerifyAccessToken needs it.
	ClientID string
	// ClientSecret is the secret of a confidential client. Without it the client is public and sends client_id in the
	// body.
	ClientSecret string
	// AuthMethod is how a client with a secret authenticates: ClientSecretBasic when empty.
	AuthMethod AuthMethod
	// HTTPClient sends the requests instead of the built-in client, for example for a proxy or a private certificate
	// authority. The Client works on a copy that does not follow redirects. When its Transport is not an
	// *http.Transport, it must verify TLS certificates, must not send a request again on its own, must obey the
	// request's context, and must return ErrNotSent for a request that was certainly not sent.
	HTTPClient *http.Client
	// Timeout is the time one token or revocation request, one discovery (the metadata and the keys together) or one
	// later read of the keys may take: 10 seconds when 0. A refresh request takes at most 6 seconds whatever the value,
	// so that its one retry still finds the rotation the server keeps for 10 seconds.
	Timeout time.Duration
	// Clock is the source of the current time: time.Now when nil.
	Clock func() time.Time
	// ClockTolerance is the skew accepted on exp, nbf and iat: 30 seconds when 0, none when negative, at most 120
	// seconds.
	ClockTolerance time.Duration
	// Logger gets the warnings: a token of a dropped answer that could not be revoked, keys that could not be read
	// again. slog.Default() when nil. No token, code or secret is logged.
	Logger *slog.Logger
}

// String shows the issuer and the client, never the secret.
func (c Config) String() string {
	return redacted("rakomi.Config", slog.String("Issuer", c.Issuer), slog.String("ClientID", c.ClientID))
}

// GoString is String, so that %#v does not show the secret either.
func (c Config) GoString() string { return c.String() }

// LogValue is String for log/slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Client is a client of one Rakomi issuer: the authorization code flow with PKCE, the callback check, the code
// exchange, refresh with rotation, revocation, RP-initiated logout, and access-token verification for an API.
//
// Build one per issuer and OAuth client with New and share it: it is safe for concurrent use.
type Client struct {
	issuer     string
	clientID   string
	secret     string
	authMethod AuthMethod
	http       *transport
	timeout    time.Duration
	clock      func() time.Time
	monotonic  func() time.Time
	tolerance  time.Duration
	logger     *slog.Logger

	discovery document[*discovered]
	keys      document[*keySet]

	flightsLock sync.Mutex
	// flights holds the refreshes in progress by refresh token alone: a token is good for one request, whatever scope
	// that request asks for.
	flights map[string]*flight
}

// New checks the configuration and builds a client. It sends no request.
func New(config Config) (*Client, error) {
	if err := checkIssuer(config.Issuer); err != nil {
		return nil, err
	}
	for name, value := range map[string]string{"ClientID": config.ClientID, "ClientSecret": config.ClientSecret} {
		if value != "" && strings.TrimSpace(value) == "" {
			return nil, invalidOption(name + " must not be blank")
		}
	}
	switch config.AuthMethod {
	case "", ClientSecretBasic, ClientSecretPost:
	default:
		return nil, invalidOption("AuthMethod must be client_secret_basic or client_secret_post")
	}
	if config.AuthMethod != "" && config.ClientSecret == "" {
		return nil, invalidOption("AuthMethod needs a ClientSecret; without one the client is public")
	}
	if config.Timeout < 0 {
		return nil, invalidOption("Timeout must not be negative")
	}
	client := &Client{
		issuer:     config.Issuer,
		clientID:   config.ClientID,
		secret:     config.ClientSecret,
		authMethod: config.AuthMethod,
		http:       newTransport(config.HTTPClient),
		timeout:    config.Timeout,
		clock:      config.Clock,
		monotonic:  time.Now,
		tolerance:  config.ClockTolerance,
		logger:     config.Logger,
		flights:    make(map[string]*flight),
	}
	if client.timeout == 0 {
		client.timeout = defaultTimeout
	}
	if client.clock == nil {
		client.clock = time.Now
	}
	if client.tolerance == 0 {
		client.tolerance = defaultClockTolerance
	}
	client.tolerance = min(max(client.tolerance, 0), maxClockTolerance)
	return client, nil
}

// Issuer is the issuer this client was built for.
func (c *Client) Issuer() string { return c.issuer }

// ClientID is the OAuth client this client was built for, "" when it has none.
func (c *Client) ClientID() string { return c.clientID }

// String shows the issuer and the client, never the secret.
func (c *Client) String() string {
	return redacted("rakomi.Client", slog.String("Issuer", c.issuer), slog.String("ClientID", c.clientID))
}

// GoString is String, so that %#v does not show the secret either.
func (c *Client) GoString() string { return c.String() }

// LogValue is String for log/slog.
func (c *Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

func (c *Client) warn(ctx context.Context, message string, code string) {
	logger := c.logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.WarnContext(ctx, message, slog.String("code", code))
}

func (c *Client) needClientID() error {
	if c.clientID == "" {
		return newError(CodeMissingClientID, "this operation needs a ClientID")
	}
	return nil
}

func invalidOption(message string) *Error { return newError(CodeInvalidOption, "%s", message) }

// needText refuses a blank value. The error never quotes it.
func needText(value, name string) error {
	if strings.TrimSpace(value) == "" {
		return invalidOption(name + " must be a non-empty string")
	}
	return nil
}

// checkIssuer refuses an issuer that is missing or not an allowed URL.
func checkIssuer(issuer string) error {
	if strings.TrimSpace(issuer) == "" {
		return newError(CodeMissingIssuer, "the issuer is required and has no default: pass the issuer of the "+
			"environment whose tokens you accept, the exact iss value they carry")
	}
	if strings.ContainsAny(issuer, "?#") {
		return newError(CodeInvalidIssuer, "the issuer must not have a query or a fragment")
	}
	if scheme, host, ok := splitURL(issuer); !ok || scheme != "https" && !isLoopback(host) {
		return newError(CodeInvalidIssuer, "the issuer must be an https URL with a host and without user "+
			"information (http only for localhost, 127.0.0.1 or [::1])")
	}
	return nil
}

// document is something read from the issuer and kept: the value, the last failure, and the read in progress, which
// every caller that needs it shares.
type document[T any] struct {
	sync.Mutex
	value   T
	readAt  time.Time // zero: never read
	failure error
	failAt  time.Time
	current *reading[T]
}

type reading[T any] struct {
	done  chan struct{}
	value T
	err   error
}

// lastRead is when the document was last asked for, whether or not it could be read.
func (d *document[T]) lastRead() time.Time {
	if d.failAt.After(d.readAt) {
		return d.failAt
	}
	return d.readAt
}

// recentFailure is the failure of a read that ended less than failurePause ago.
func (d *document[T]) recentFailure(now time.Time) error {
	if d.failure != nil && now.Sub(d.failAt) < failurePause {
		return d.failure
	}
	return nil
}

// join returns the read in progress, or starts one. The caller holds the lock. The read runs apart from the caller: it
// ends within the time fetch allows itself, and a caller that gives up does not end it for the others. fetch returns
// when the value was read.
func (d *document[T]) join(ctx context.Context, now func() time.Time, fetch func(context.Context) (T, time.Time, error)) *reading[T] {
	if d.current != nil {
		return d.current
	}
	r := &reading[T]{done: make(chan struct{})}
	d.current = r
	go func() {
		var at time.Time
		defer func() {
			if p := recover(); p != nil {
				// A panic of the caller's transport or clock must not end the process from here.
				r.err = newError(CodeDiscoveryFailed, "reading from the issuer panicked").because(fmt.Errorf("panic: %T", p))
			}
			d.Lock()
			if r.err == nil {
				d.value, d.readAt, d.failure = r.value, at, nil
			} else {
				d.failure, d.failAt = r.err, now()
			}
			d.current = nil
			d.Unlock()
			close(r.done)
		}()
		r.value, at, r.err = fetch(context.WithoutCancel(ctx))
	}()
	return r
}

// wait returns what the read found, or the context's error when the caller gives up first.
func (r *reading[T]) wait(ctx context.Context) (T, error) {
	select {
	case <-r.done:
		return r.value, r.err
	case <-ctx.Done():
		var none T
		return none, contextError(CodeDiscoveryFailed, ctx.Err())
	}
}

// contextError is the end of the caller's context: a deadline is discovery/timeout, anything else has the code given.
func contextError(code string, err error) *Error {
	if errors.Is(err, context.DeadlineExceeded) && code == CodeDiscoveryFailed {
		code = CodeDiscoveryTimeout
	}
	return newError(code, "the context ended before the issuer answered").because(err)
}

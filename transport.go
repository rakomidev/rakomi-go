package rakomi

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// maxBodyBytes is the largest answer read.
	maxBodyBytes   = 1 << 20
	connectTimeout = 5 * time.Second
	userAgent      = "rakomi-go/" + Version
)

// errTooLarge is an answer longer than maxBodyBytes.
var errTooLarge = errors.New("the answer is larger than 1 MiB")

// transport sends the requests of a client. It never follows a redirect.
type transport struct {
	client *http.Client
	// traced: the round tripper is an *http.Transport, which reports when a connection is ready.
	traced bool
}

func newTransport(own *http.Client) *transport {
	if own == nil {
		own = &http.Client{Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            (&net.Dialer{Timeout: connectTimeout}).DialContext,
			TLSHandshakeTimeout:    connectTimeout,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			MaxResponseHeaderBytes: maxBodyBytes,
			DisableCompression:     true,
			// A request on a kept connection the server has just closed would end without an answer.
			DisableKeepAlives: true,
		}}
	}
	// A copy, so that the caller's client keeps its own redirect policy.
	client := *own
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	round := client.Transport
	if round == nil {
		round = http.DefaultTransport
	}
	_, traced := round.(*http.Transport)
	return &transport{client: &client, traced: traced}
}

// answer is a whole HTTP answer.
type answer struct {
	status int
	header http.Header
	body   []byte
}

func (a *answer) ok() bool { return a.status >= 200 && a.status < 300 }

// get reads one document.
func (t *transport) get(ctx context.Context, url string) (*answer, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	response, err := t.client.Do(request)
	if err != nil {
		return nil, err
	}
	return readAnswer(response)
}

// post sends one form. notSent reports, for an error, that the form was certainly not sent.
func (t *transport) post(ctx context.Context, url string, header http.Header, form string) (*answer, *postError) {
	var asked, connected atomic.Bool
	if t.traced {
		// GetConn comes when the transport looks for a connection, GotConn once one is ready, its TLS handshake included,
		// and before anything is written. A protocol registered with the transport may report neither.
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GetConn: func(string) { asked.Store(true) },
			GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
		})
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(form))
	if err != nil {
		return nil, &postError{notSent: true, cause: err}
	}
	request.Header = header.Clone()
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", userAgent)
	response, err := t.client.Do(request)
	if err != nil {
		return nil, &postError{
			notSent: errors.Is(err, ErrNotSent) || asked.Load() && !connected.Load(),
			cause:   safeCause(err, asked.Load()),
		}
	}
	got, err := readAnswer(response)
	if err != nil {
		return nil, &postError{cause: safeCause(err, asked.Load())}
	}
	return got, nil
}

// postError is a form without an answer.
type postError struct {
	notSent bool
	cause   error
}

// safeCause is the part of a failure that cannot quote the form. Only the errors of an *http.Transport that looked for a
// connection itself are kept whole: any other round tripper may put anything in its error.
func safeCause(err error, own bool) error {
	for _, known := range []error{context.Canceled, context.DeadlineExceeded, ErrNotSent, errTooLarge} {
		if errors.Is(err, known) {
			return known
		}
	}
	if own {
		return err
	}
	return nil
}

// readAnswer reads the whole answer: one that is cut short or too large is an error.
func readAnswer(response *http.Response) (*answer, error) {
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBodyBytes {
		return nil, errTooLarge
	}
	return &answer{status: response.StatusCode, header: response.Header, body: body}, nil
}

// maxAge is the max-age directive of a Cache-Control header.
func maxAge(header http.Header) (time.Duration, bool) {
	for _, line := range header.Values("Cache-Control") {
		for directive := range strings.SplitSeq(line, ",") {
			name, value, _ := strings.Cut(directive, "=")
			if !strings.EqualFold(strings.TrimSpace(name), "max-age") {
				continue
			}
			// Capped so that the conversion cannot overflow.
			seconds, err := strconv.ParseUint(strings.TrimSpace(value), 10, 31)
			if err == nil {
				return time.Duration(seconds) * time.Second, true
			}
			if errors.Is(err, strconv.ErrRange) {
				return keysMaxAge, true
			}
		}
	}
	return 0, false
}

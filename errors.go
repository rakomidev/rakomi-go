package rakomi

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// Codes of the errors this package reports itself. Error.Code can also be "oauth/<error>" for any error of
// RFC 6749 section 5.2, RFC 7009, OpenID Connect Core or RFC 8707 the authorization server sends, for example
// "oauth/invalid_grant" or "oauth/access_denied".
const (
	CodeMissingIssuer        = "config/missing_issuer"
	CodeInvalidIssuer        = "config/invalid_issuer"
	CodeMissingClientID      = "config/missing_client_id"
	CodeInvalidOption        = "config/invalid_option"
	CodeMissingPin           = "config/missing_pin"
	CodeMissingNonce         = "config/missing_nonce"
	CodeUnsupportedOperation = "config/unsupported_operation"

	CodeDiscoveryFailed          = "discovery/failed"
	CodeDiscoveryIssuerMismatch  = "discovery/issuer_mismatch"
	CodeDiscoveryTimeout         = "discovery/timeout"
	CodeDiscoveryTooLarge        = "discovery/too_large"
	CodeDiscoveryInvalidDocument = "discovery/invalid_document"

	CodeStateMismatch = "state/mismatch"

	CodeInvalidRequest         = "oauth/invalid_request"
	CodeInvalidClient          = "oauth/invalid_client"
	CodeInvalidGrant           = "oauth/invalid_grant"
	CodeServerError            = "oauth/server_error"
	CodeIssuerMismatch         = "oauth/issuer_mismatch"
	CodeInvalidTokenResponse   = "oauth/invalid_token_response"
	CodeNetworkError           = "oauth/network_error"
	CodeTemporarilyUnavailable = "oauth/temporarily_unavailable"

	// CodeRefreshOutcomeUnknown means the server may have rotated the refresh token and its answer was lost. End the
	// session and sign the user in again; never present that refresh token again.
	CodeRefreshOutcomeUnknown = "auth/refresh_outcome_unknown"
	CodeEnvironmentMismatch   = "auth/environment_mismatch"

	CodeTokenMalformed        = "token/malformed"
	CodeTokenInvalidAlgorithm = "token/invalid_algorithm"
	CodeTokenInvalidSignature = "token/invalid_signature"
	CodeTokenInvalidIssuer    = "token/invalid_issuer"
	CodeTokenInvalidAudience  = "token/invalid_audience"
	CodeTokenInvalidType      = "token/invalid_type"
	CodeTokenExpired          = "token/expired"
	CodeTokenNotYetValid      = "token/not_yet_valid"
	CodeTokenMissingClaims    = "token/missing_claims"
	CodeTokenRevoked          = "token/revoked"
	CodeTokenTenantMismatch   = "token/tenant_mismatch"
	CodeTokenClientMismatch   = "token/client_mismatch"
	CodeTokenClientIDConflict = "token/client_id_conflict"
	CodeTokenInvalidNonce     = "token/invalid_nonce"
	CodeTokenInvalidDPoPProof = "token/invalid_dpop_proof"

	CodeJWKSFetchFailed   = "jwks/fetch_failed"
	CodeJWKSNoMatchingKey = "jwks/no_matching_key"
)

// ErrNotSent is what the transport of a Config.HTTPClient of your own returns (or wraps) when a request was certainly
// not sent: the name was not found, or the connection or the TLS handshake failed. A refresh token is then still good;
// after any other error of such a transport it may have been used. An *http.Transport needs none of this: the client
// sees for itself whether a connection was ready.
var ErrNotSent = errors.New("rakomi: the request was not sent")

// Error is every failure of this package. Get it with errors.As, or its code with ErrorCode.
//
// Neither the message nor the wrapped cause holds a client secret, an authorization code, a PKCE verifier or a token.
type Error struct {
	// Code is stable and is what your code compares: "namespace/name".
	Code string
	// Message says what happened, for a developer.
	Message string
	// Status is the HTTP status, 0 when the server did not answer.
	Status int
	// OAuthError is the error value the server sent (RFC 6749, section 5.2).
	OAuthError string
	// OAuthErrorDescription is the error_description the server sent.
	OAuthErrorDescription string
	// RequestID is the X-Request-Id header, or request_id in the body.
	RequestID string
	// RetryAfter is how long to wait before trying again, from the Retry-After header: at most 120 seconds, 0 when the
	// server named no time.
	RetryAfter time.Duration

	cause error
}

func (e *Error) Error() string {
	return "rakomi: " + e.Message + " (" + e.Code + ")"
}

// Unwrap returns the cause: a context's error, or why a connection failed; nil when there is none.
func (e *Error) Unwrap() error { return e.cause }

// ErrorCode returns the Code of the *Error in err's chain, "" when there is none.
func ErrorCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func newError(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func (e *Error) because(cause error) *Error {
	e.cause = cause
	return e
}

// oauthErrors are the error values of RFC 6749 section 5.2, RFC 7009, OpenID Connect Core 3.1.2.6, RFC 8707 and
// RFC 9449 that keep their name as "oauth/<error>". Any other becomes oauth/server_error with the value in OAuthError.
var oauthErrors = []string{
	"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type",
	"invalid_scope", "access_denied", "unsupported_response_type", "server_error", "temporarily_unavailable",
	"unsupported_token_type", "invalid_token", "insufficient_scope", "interaction_required", "login_required",
	"account_selection_required", "consent_required", "invalid_request_uri", "invalid_request_object",
	"request_not_supported", "request_uri_not_supported", "registration_not_supported", "invalid_target",
	"invalid_dpop_proof", "use_dpop_nonce",
}

// sentError is an error the authorization server sent. The value of an unknown one is only in OAuthError.
func sentError(message, sent, description string) *Error {
	e := &Error{Code: CodeServerError, Message: message, OAuthError: sent, OAuthErrorDescription: description}
	if slices.Contains(oauthErrors, sent) {
		e.Code = "oauth/" + sent
		e.Message += ": " + sent
	}
	return e
}

// redacted prints a value whose fields may hold secrets: only what is listed.
func redacted(name string, shown ...slog.Attr) string {
	out := name + "{"
	for i, attr := range shown {
		if i > 0 {
			out += " "
		}
		out += fmt.Sprintf("%s:%q", attr.Key, attr.Value.String())
	}
	return out + "}"
}

package rakomi

import (
	"context"
	"net/http"
	"strings"
)

type accessTokenKey struct{}

// AccessTokenFromContext returns the token RequireAccessToken verified for this request.
func AccessTokenFromContext(ctx context.Context) (*AccessToken, bool) {
	token, ok := ctx.Value(accessTokenKey{}).(*AccessToken)
	return token, ok
}

// RequireAccessToken returns a net/http middleware that lets a request through only with an access token VerifyAccessToken
// accepts, in the Authorization header (RFC 6750, section 2.1). The handler gets the token with AccessTokenFromContext.
//
// Without a token, or with one that is refused, the answer is 401 with a WWW-Authenticate header; with a repeated or
// malformed header it is 400; while the issuer's keys cannot be read it is 503. The answer never says why a token was
// refused. Checks that VerifyAccessToken would refuse are an error here, before any request is served.
func (c *Client) RequireAccessToken(checks AccessTokenChecks) (func(http.Handler) http.Handler, error) {
	if err := checks.validate(); err != nil {
		return nil, err
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, status, challenge := bearerToken(r)
			if status == 0 {
				verified, err := c.VerifyAccessToken(r.Context(), token, checks)
				if err == nil {
					next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accessTokenKey{}, verified)))
					return
				}
				status, challenge = http.StatusUnauthorized, `Bearer error="invalid_token"`
				if ErrorCode(err) == CodeJWKSFetchFailed {
					status, challenge = http.StatusServiceUnavailable, ""
				}
			}
			if challenge != "" {
				w.Header().Set("WWW-Authenticate", challenge)
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, http.StatusText(status), status)
		})
	}, nil
}

// bearerToken is the token of the Authorization header, or the status and challenge to answer with.
func bearerToken(r *http.Request) (token string, status int, challenge string) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", http.StatusUnauthorized, "Bearer"
	}
	const invalidRequest = `Bearer error="invalid_request"`
	if len(values) > 1 {
		return "", http.StatusBadRequest, invalidRequest
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", http.StatusUnauthorized, "Bearer"
	}
	token = strings.Trim(token, " ")
	if token == "" || strings.ContainsAny(token, " ,\t") {
		return "", http.StatusBadRequest, invalidRequest
	}
	return token, 0, ""
}

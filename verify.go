package rakomi

import (
	"context"
	"log/slog"
	"strings"
	"time"
)

const (
	platformAudience  = "https://api.rakomi.com"
	maxAccessTokenAge = 3660 * time.Second
)

// AccessTokenChecks is what VerifyAccessToken requires of a token besides its signature, issuer and times.
type AccessTokenChecks struct {
	// Audience is the resource your API is registered as: aud must be exactly this string. When empty, aud must be the
	// Rakomi platform audience and RequiredTenantID is mandatory.
	Audience string
	// RequiredTenantID is the tenant the token must be for, when not empty.
	RequiredTenantID string
	// RequiredClientID is the client the token must have been issued to, when not empty.
	RequiredClientID string
}

func (checks AccessTokenChecks) validate() error {
	if checks.Audience == "" && checks.RequiredTenantID == "" {
		return newError(CodeMissingPin, "without an Audience, RequiredTenantID is mandatory")
	}
	for name, value := range map[string]string{
		"Audience": checks.Audience, "RequiredTenantID": checks.RequiredTenantID, "RequiredClientID": checks.RequiredClientID,
	} {
		if value != "" && strings.TrimSpace(value) == "" {
			return invalidOption(name + " must not be blank")
		}
	}
	return nil
}

// AccessToken is a verified access token.
type AccessToken struct {
	// UserID is the sub of a user token. It is "" for a machine-to-machine token, whose sub names the client.
	UserID string
	// ClientID is the client the token was issued to: client_id (RFC 9068, section 2.2), else azp (OpenID Connect Core,
	// section 2). It is "" when a user token names none.
	ClientID string
	// IsM2M reports a machine-to-machine token.
	IsM2M bool
	// IsAnonymous reports a guest, who has no email until the account is claimed.
	IsAnonymous bool
	// Claims is the whole payload. Numbers are float64.
	Claims map[string]any
}

// String shows the ids, not the claims.
func (t AccessToken) String() string {
	return redacted("rakomi.AccessToken", slog.String("UserID", t.UserID), slog.String("ClientID", t.ClientID),
		slog.Bool("IsM2M", t.IsM2M), slog.Bool("IsAnonymous", t.IsAnonymous))
}

// GoString is String.
func (t AccessToken) GoString() string { return t.String() }

// LogValue is String for log/slog.
func (t AccessToken) LogValue() slog.Value { return slog.StringValue(t.String()) }

// VerifyAccessToken verifies an access token for your API.
//
// The key is chosen by kid from the issuer's key set and names the algorithm: RS256, PS256 or ES256. The key set is read
// again every 5 minutes; while the issuer cannot be reached, the keys kept are used until their max-age, at most 1 hour,
// has passed.
func (c *Client) VerifyAccessToken(ctx context.Context, token string, checks AccessTokenChecks) (*AccessToken, error) {
	if err := checks.validate(); err != nil {
		return nil, err
	}
	claims, epoch, err := c.verifiedClaims(ctx, token, true)
	if err != nil {
		return nil, err
	}
	// iss and aud first: a token without one has a wrong issuer or audience.
	if err := c.checkTokenIssuer(claims); err != nil {
		return nil, err
	}
	audience := checks.Audience
	if audience == "" {
		audience = platformAudience
	}
	if claims["aud"] != audience {
		return nil, newError(CodeTokenInvalidAudience, "the token is not for this audience")
	}
	clientID, err := tokenClientID(claims)
	if err != nil {
		return nil, err
	}
	verified := &AccessToken{
		ClientID:    clientID,
		IsM2M:       claims["m2m"] == true,
		IsAnonymous: claims["is_anonymous"] == true,
		Claims:      claims,
	}
	required := []string{"sub", "tenant_id", "jti"}
	if !verified.IsM2M {
		verified.UserID = text(claims, "sub")
		required = append(required, "sid")
		if !verified.IsAnonymous {
			required = append(required, "email")
		}
	} else if clientID == "" {
		return nil, newError(CodeTokenMissingClaims, "a machine-to-machine token names no client")
	}
	if err := needClaims(claims, required...); err != nil {
		return nil, err
	}
	issued, err := c.checkTimes(claims)
	if err != nil {
		return nil, err
	}
	now := seconds(c.clock())
	switch cnf, _ := claims["cnf"].(map[string]any); {
	case issued < now-maxAccessTokenAge.Seconds()-c.tolerance.Seconds():
		return nil, newError(CodeTokenExpired, "the token was issued too long ago")
	case text(claims, "rkm_env") == "":
		return nil, newError(CodeEnvironmentMismatch, "the token names no environment")
	case epoch > 0 && epoch <= now && issued < epoch:
		return nil, newError(CodeTokenRevoked, "the token was issued before the issuer's revocation epoch")
	case has(cnf, "jkt"):
		return nil, newError(CodeTokenInvalidDPoPProof, "DPoP-bound tokens are not verified by this method")
	case checks.RequiredTenantID != "" && claims["tenant_id"] != checks.RequiredTenantID:
		return nil, newError(CodeTokenTenantMismatch, "the token is for another tenant")
	case checks.RequiredClientID != "" && clientID != checks.RequiredClientID:
		return nil, newError(CodeTokenClientMismatch, "the token was issued to another client")
	}
	return verified, nil
}

func has(object map[string]any, name string) bool {
	_, present := object[name]
	return present
}

// verifiedClaims returns the payload of a token whose signature verifies with a key of the issuer, and the revocation
// epoch published with that key.
func (c *Client) verifiedClaims(ctx context.Context, token string, access bool) (map[string]any, float64, error) {
	parsed, err := parseJWS(token)
	if err != nil {
		return nil, 0, err
	}
	alg := text(parsed.header, "alg")
	if !isAlgorithm(alg) {
		return nil, 0, newError(CodeTokenInvalidAlgorithm, "alg must be RS256, PS256 or ES256")
	}
	if has(parsed.header, "crit") {
		// RFC 7515, section 4.1.11: a critical extension this package does not know must be refused.
		return nil, 0, malformed("the token has a critical header extension (crit)")
	}
	kid := text(parsed.header, "kid")
	if kid == "" {
		return nil, 0, malformed("the token names no kid")
	}
	typ := strings.ToLower(text(parsed.header, "typ"))
	if access && typ != "at+jwt" && typ != "application/at+jwt" {
		return nil, 0, newError(CodeTokenInvalidType, "typ must be at+jwt")
	}
	key, set, err := c.keyFor(ctx, kid)
	if err != nil {
		return nil, 0, err
	}
	if key.alg != alg {
		return nil, 0, newError(CodeTokenInvalidAlgorithm, "alg differs from the algorithm of the key")
	}
	if !key.verifies(parsed.signed, parsed.signature) {
		return nil, 0, newError(CodeTokenInvalidSignature, "the signature does not verify")
	}
	return parsed.payload, set.epoch, nil
}

func (c *Client) verifyIDToken(ctx context.Context, token, nonce string, needNonce bool) (map[string]any, error) {
	claims, _, err := c.verifiedClaims(ctx, token, false)
	if err != nil {
		return nil, err
	}
	if err := c.checkTokenIssuer(claims); err != nil {
		return nil, err
	}
	forClient := claims["aud"] == c.clientID
	if list, isList := claims["aud"].([]any); isList && claims["azp"] == c.clientID {
		for _, audience := range list {
			forClient = forClient || audience == c.clientID
		}
	}
	if !forClient {
		return nil, newError(CodeTokenInvalidAudience, "the ID token is not for this client")
	}
	if err := needClaims(claims, "sub"); err != nil {
		return nil, err
	}
	if _, err := c.checkTimes(claims); err != nil {
		return nil, err
	}
	if needNonce && !sameSecret(text(claims, "nonce"), nonce) {
		return nil, newError(CodeTokenInvalidNonce, "the ID token's nonce is not the one stored for this sign-in")
	}
	return claims, nil
}

func (c *Client) checkTokenIssuer(claims map[string]any) error {
	if claims["iss"] != c.issuer {
		return newError(CodeTokenInvalidIssuer, "the token's iss is not the configured issuer")
	}
	return nil
}

// checkTimes checks exp, nbf and iat, and returns iat.
func (c *Client) checkTimes(claims map[string]any) (float64, error) {
	for _, name := range []string{"exp", "iat"} {
		if claims[name] == nil {
			return 0, missingClaims(name)
		}
	}
	dates := map[string]float64{}
	for _, name := range []string{"exp", "iat", "nbf"} {
		if claims[name] == nil {
			continue
		}
		date, isNumber := claims[name].(float64)
		if !isNumber {
			return 0, malformed(name + " must be a number")
		}
		dates[name] = date
	}
	now, tolerance := seconds(c.clock()), c.tolerance.Seconds()
	if dates["exp"] < now-tolerance {
		return 0, newError(CodeTokenExpired, "the token has expired")
	}
	if notBefore, present := dates["nbf"]; dates["iat"] > now+tolerance || present && notBefore > now+tolerance {
		return 0, newError(CodeTokenNotYetValid, "the token is not valid yet")
	}
	return dates["iat"], nil
}

// seconds is a time as a NumericDate.
func seconds(at time.Time) float64 {
	return float64(at.Unix()) + float64(at.Nanosecond())/1e9
}

// tokenClientID is the client the token was issued to: client_id, else azp; "" when it names none. A claim that is there,
// even null, must be a non-empty string, and two different ones conflict.
func tokenClientID(claims map[string]any) (string, error) {
	found := ""
	for _, name := range []string{"client_id", "azp"} {
		if !has(claims, name) {
			continue
		}
		value := text(claims, name)
		if value == "" {
			return "", newError(CodeTokenMissingClaims, "client_id and azp, when present, must be non-empty strings")
		}
		if found != "" && found != value {
			return "", newError(CodeTokenClientIDConflict, "client_id and azp name different clients")
		}
		found = value
	}
	return found, nil
}

func needClaims(claims map[string]any, names ...string) error {
	var missing []string
	for _, name := range names {
		if text(claims, name) == "" {
			missing = append(missing, name)
		}
	}
	if missing != nil {
		return missingClaims(missing...)
	}
	return nil
}

func missingClaims(names ...string) *Error {
	return newError(CodeTokenMissingClaims, "the token lacks a usable %s", strings.Join(names, ", "))
}

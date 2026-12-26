package rakomi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"strings"
)

// jws is a compact JWS taken apart.
type jws struct {
	header, payload map[string]any
	signed          string
	signature       []byte
}

func malformed(message string) *Error { return newError(CodeTokenMalformed, "%s", message) }

// parseJWS reads three base64url parts whose first two are JSON objects.
func parseJWS(token string) (*jws, error) {
	refused := malformed("the token is not a compact JWS")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, refused
	}
	object := func(part string) map[string]any {
		data, err := decodeBase64URL(part)
		if err != nil {
			return nil
		}
		value, _ := parseObject(data, false)
		return value
	}
	parsed := &jws{header: object(parts[0]), payload: object(parts[1]), signed: parts[0] + "." + parts[1]}
	var err error
	parsed.signature, err = decodeBase64URL(parts[2])
	if err != nil || parsed.header == nil || parsed.payload == nil {
		return nil, refused
	}
	return parsed, nil
}

// verifyingKey is a public key with the algorithm its JWK names. The token never picks the algorithm.
type verifyingKey struct {
	alg string
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
}

func isAlgorithm(alg string) bool { return alg == "RS256" || alg == "PS256" || alg == "ES256" }

// parseKey returns the key of a JWK, nil when it cannot be used: use absent or "sig", an allowed alg and the key type
// of that alg (RSA of 2048 to 8192 bits with an odd exponent from 65537, or EC P-256).
func parseKey(jwk map[string]any) *verifyingKey {
	if use := jwk["use"]; use != nil && use != "sig" {
		return nil
	}
	// nil when it is not base64url: DecodeString returns what it read before the error.
	member := func(name string) []byte {
		value, err := decodeBase64URL(text(jwk, name))
		if err != nil {
			return nil
		}
		return value
	}
	alg := text(jwk, "alg")
	switch kty := text(jwk, "kty"); {
	case (alg == "RS256" || alg == "PS256") && kty == "RSA":
		n, e := new(big.Int).SetBytes(member("n")), new(big.Int).SetBytes(member("e"))
		// NIST SP 800-56B Rev. 2, section 6.2: an odd exponent of at least 65537. crypto/rsa takes up to 31 bits.
		if n.BitLen() < 2048 || n.BitLen() > 8192 || n.Bit(0) == 0 || e.BitLen() > 31 || e.Int64() < 65537 || e.Bit(0) == 0 {
			return nil
		}
		return &verifyingKey{alg: alg, rsa: &rsa.PublicKey{N: n, E: int(e.Int64())}}
	case alg == "ES256" && kty == "EC" && text(jwk, "crv") == "P-256":
		x, y := member("x"), member("y")
		if len(x) != 32 || len(y) != 32 {
			return nil
		}
		// It refuses a point that is not on the curve.
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil
		}
		return &verifyingKey{alg: alg, ec: key}
	}
	return nil
}

// verifies checks a signature with the key's own algorithm.
func (k *verifyingKey) verifies(signed string, signature []byte) bool {
	digest := sha256.Sum256([]byte(signed))
	switch k.alg {
	case "RS256":
		// crypto/rsa refuses a signature that is not below the modulus (RFC 8017, section 5.2.2, step 1).
		return rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, digest[:], signature) == nil
	case "PS256":
		// RFC 7518, section 3.5: the salt is as long as the hash.
		return rsa.VerifyPSS(k.rsa, crypto.SHA256, digest[:], signature,
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case "ES256":
		// r and s of 32 bytes each (RFC 7518, section 3.4).
		return len(signature) == 64 && ecdsa.Verify(k.ec, digest[:],
			new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	}
	return false
}

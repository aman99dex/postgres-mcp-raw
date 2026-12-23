// Package auth validates OAuth access tokens issued for this server.
package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Verifier checks JWT access tokens against a JWKS.
type Verifier struct {
	source string // https URL or file path
	parser *jwt.Parser

	mu     sync.Mutex
	keys   map[string]any
	tried  time.Time // last attempt to fetch, successful or not
	loaded time.Time // last success
}

// refetchEvery bounds how often an unknown key id can make us call the JWKS URL,
// so a stream of forged tokens cannot turn this server into a load generator.
const refetchEvery = time.Minute

// maxAge bounds how long a key removed by the issuer is still trusted here.
const maxAge = 10 * time.Minute

// NewVerifier loads the key set and fails if it cannot be read.
func NewVerifier(ctx context.Context, jwks, issuer, audience string) (*Verifier, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("issuer and audience are required")
	}
	if strings.HasPrefix(jwks, "http://") {
		return nil, errors.New("JWKS URL must use https")
	}
	v := &Verifier{source: jwks, parser: jwt.NewParser(
		// Asymmetric only. Allowing HS256 here would let anyone sign tokens with
		// the public key; allowing "none" would let anyone in.
		jwt.WithValidMethods([]string{"RS256", "ES256", "EdDSA"}),
		jwt.WithIssuer(issuer),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v, v.load(ctx)
}

type claims struct {
	jwt.RegisteredClaims
	Scope string `json:"scope"`
}

// Verify returns the token's subject and scopes.
func (v *Verifier) Verify(ctx context.Context, token string) (subject string, scopes []string, err error) {
	var c claims
	_, err = v.parser.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return v.key(ctx, kid)
	})
	if err != nil {
		return "", nil, err
	}
	if c.Subject == "" {
		return "", nil, errors.New("token has no subject")
	}
	return c.Subject, strings.Fields(c.Scope), nil
}

func (v *Verifier) key(ctx context.Context, kid string) (any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, known := v.keys[kid]
	if age := time.Since(v.loaded); age >= maxAge || !known {
		if time.Since(v.tried) >= refetchEvery {
			// Not the caller's context: hanging up must not abort the fetch, or
			// forged tokens could keep new keys from ever loading.
			if err := v.load(context.WithoutCancel(ctx)); err == nil {
				k, known = v.keys[kid]
			} else if !known || age >= 2*maxAge { // ride out a short outage, not a long one
				return nil, err
			}
		} else if age >= 2*maxAge {
			return nil, errors.New("signing keys are out of date")
		}
	}
	if known {
		return k, nil
	}
	return nil, fmt.Errorf("unknown key id %q", kid)
}

func (v *Verifier) load(ctx context.Context) error {
	v.tried = time.Now()
	raw, err := read(ctx, v.source)
	if err != nil {
		return fmt.Errorf("load JWKS: %w", err)
	}
	keys, err := parseJWKS(raw)
	if err != nil {
		return fmt.Errorf("load JWKS: %w", err)
	}
	v.keys, v.loaded = keys, time.Now()
	return nil
}

func read(ctx context.Context, source string) ([]byte, error) {
	if !strings.HasPrefix(source, "https://") {
		return os.ReadFile(source)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", source, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func parseJWKS(raw []byte) (map[string]any, error) {
	var set struct {
		Keys []struct{ Kty, Kid, Use, Crv, N, E, X, Y string }
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	keys := map[string]any{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		var key any
		var err error
		switch {
		case k.Kty == "RSA":
			key, err = rsaKey(k.N, k.E)
		case k.Kty == "EC" && k.Crv == "P-256":
			key, err = ecKey(k.X, k.Y)
		case k.Kty == "OKP" && k.Crv == "Ed25519":
			key, err = edKey(k.X)
		default:
			continue // a key type we do not accept; other keys may still be usable
		}
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", k.Kid, err)
		}
		keys[k.Kid] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable signing keys")
	}
	return keys, nil
}

func rsaKey(n, e string) (any, error) {
	nb, err1 := base64.RawURLEncoding.DecodeString(n)
	eb, err2 := base64.RawURLEncoding.DecodeString(e)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	exp := new(big.Int).SetBytes(eb)
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(exp.Int64())}
	if key.N.BitLen() < 2048 || !exp.IsInt64() || key.E < 3 {
		return nil, errors.New("RSA key is too weak or malformed")
	}
	return key, nil
}

func ecKey(x, y string) (any, error) {
	xb, err1 := base64.RawURLEncoding.DecodeString(x)
	yb, err2 := base64.RawURLEncoding.DecodeString(y)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	// Uncompressed point encoding; the parser rejects points off the curve.
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, xb...), yb...))
}

func edKey(x string) (any, error) {
	b, err := base64.RawURLEncoding.DecodeString(x)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, errors.New("wrong Ed25519 key size")
	}
	return ed25519.PublicKey(b), nil
}

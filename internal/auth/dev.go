package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const devKeyID = "dev"

// DevToken signs a token with a throwaway key, creating the key and its JWKS on
// first use. It stands in for an authorization server on a developer's machine.
func DevToken(dir, issuer, audience, subject, scope string, ttl time.Duration) (string, error) {
	keyPath := filepath.Join(dir, "key.seed")
	seed, err := os.ReadFile(keyPath)
	if errors.Is(err, fs.ErrNotExist) {
		_, key, gerr := ed25519.GenerateKey(nil)
		if gerr != nil {
			return "", gerr
		}
		seed = key.Seed()
		if err = os.MkdirAll(dir, 0o700); err == nil {
			err = os.WriteFile(keyPath, seed, 0o600)
		}
	}
	if err != nil {
		return "", err
	}
	if len(seed) != ed25519.SeedSize {
		return "", errors.New(keyPath + " is not an Ed25519 seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	jwks, err := json.Marshal(map[string]any{"keys": []any{map[string]string{
		"kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": devKeyID,
		"x": base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	}}})
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "jwks.json"), jwks, 0o644); err != nil {
		return "", err
	}
	now := time.Now()
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"iss": issuer, "aud": audience, "sub": subject, "scope": scope,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix(),
	})
	t.Header["kid"] = devKeyID
	return t.SignedString(key)
}

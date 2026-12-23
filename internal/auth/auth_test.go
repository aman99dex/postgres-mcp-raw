package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	iss = "https://issuer.test"
	aud = "https://db.test/mcp"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestVerify(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ek.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	jwks := fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"r","n":%q,"e":%q},{"kty":"EC","crv":"P-256","kid":"e","x":%q,"y":%q},{"kty":"oct","kid":"o","k":"AAAA"}]}`,
		b64(rk.N.Bytes()), b64(big.NewInt(int64(rk.E)).Bytes()), b64(pt[1:33]), b64(pt[33:]))
	path := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(path, []byte(jwks), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(t.Context(), path, iss, aud)
	if err != nil {
		t.Fatal(err)
	}

	base := func(change func(jwt.MapClaims)) jwt.MapClaims {
		c := jwt.MapClaims{"iss": iss, "aud": aud, "sub": "agent", "scope": "db:read db:write", "exp": time.Now().Add(time.Minute).Unix()}
		if change != nil {
			change(c)
		}
		return c
	}
	sign := func(m jwt.SigningMethod, kid string, key any, c jwt.MapClaims) string {
		tok := jwt.NewWithClaims(m, c)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, tc := range []struct {
		name  string
		token string
		ok    bool
	}{
		{"rsa", sign(jwt.SigningMethodRS256, "r", rk, base(nil)), true},
		{"ec", sign(jwt.SigningMethodES256, "e", ek, base(nil)), true},
		{"audience list", sign(jwt.SigningMethodRS256, "r", rk, base(func(c jwt.MapClaims) { c["aud"] = []string{"x", aud} })), true},
		{"token for another service", sign(jwt.SigningMethodRS256, "r", rk, base(func(c jwt.MapClaims) { c["aud"] = "https://other.test" })), false},
		{"no audience", sign(jwt.SigningMethodRS256, "r", rk, base(func(c jwt.MapClaims) { delete(c, "aud") })), false},
		{"other issuer", sign(jwt.SigningMethodRS256, "r", rk, base(func(c jwt.MapClaims) { c["iss"] = "https://evil.test" })), false},
		{"expired", sign(jwt.SigningMethodRS256, "r", rk, base(func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() })), false},
		{"never expires", sign(jwt.SigningMethodRS256, "r", rk, base(func(c jwt.MapClaims) { delete(c, "exp") })), false},
		{"no subject", sign(jwt.SigningMethodRS256, "r", rk, base(func(c jwt.MapClaims) { delete(c, "sub") })), false},
		{"alg none", sign(jwt.SigningMethodNone, "r", jwt.UnsafeAllowNoneSignatureType, base(nil)), false},
		{"public key used as HMAC secret", sign(jwt.SigningMethodHS256, "r", rk.N.Bytes(), base(nil)), false},
		{"key type confusion", sign(jwt.SigningMethodRS256, "e", rk, base(nil)), false},
		{"unknown key", sign(jwt.SigningMethodRS256, "zzz", rk, base(nil)), false},
		{"garbage", "a.b.c", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub, scopes, err := v.Verify(t.Context(), tc.token)
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v, err=%v", tc.ok, err)
			}
			if tc.ok && (sub != "agent" || len(scopes) != 2) {
				t.Fatalf("got %q %v", sub, scopes)
			}
		})
	}
}

func TestDevTokenAndKeyRotation(t *testing.T) {
	dir := t.TempDir()
	tok, err := DevToken(dir, iss, aud, "me", "db:read", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(t.Context(), filepath.Join(dir, "jwks.json"), iss, aud)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Verify(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	// A new key appears at the issuer: picked up once the refetch window passes.
	good := v.keys
	v.keys = map[string]any{}
	if _, _, err := v.Verify(t.Context(), tok); err == nil {
		t.Fatal("refetched inside the window")
	}
	v.tried = time.Now().Add(-2 * refetchEvery)
	hungUp, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := v.Verify(hungUp, tok); err != nil || len(v.keys) != len(good) {
		t.Fatalf("rotation: %v", err)
	}

	// The issuer drops the key: trusted until maxAge, then not.
	other := t.TempDir()
	if _, err := DevToken(other, iss, aud, "x", "", time.Minute); err != nil {
		t.Fatal(err)
	}
	newer, err := os.ReadFile(filepath.Join(other, "jwks.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "jwks.json"), newer, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Verify(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	stale := func(age time.Duration) { v.tried, v.loaded = time.Now().Add(-age), time.Now().Add(-age) }
	stale(maxAge)
	if _, _, err := v.Verify(t.Context(), tok); err == nil {
		t.Fatal("a removed key is still trusted after maxAge")
	}

	// The issuer is down: keep the keys for a while, not forever.
	v.keys, v.source = good, "missing.json"
	stale(maxAge)
	if _, _, err := v.Verify(t.Context(), tok); err != nil {
		t.Fatalf("short outage: %v", err)
	}
	stale(2 * maxAge)
	for range 2 { // the second time the fetch is rate limited
		if _, _, err := v.Verify(t.Context(), tok); err == nil {
			t.Fatal("keys outlived a long outage")
		}
	}
}

func TestVerifierRefusesUnsafeConfig(t *testing.T) {
	for _, a := range [][3]string{{"http://x/jwks", iss, aud}, {"missing.json", iss, aud}, {"missing.json", "", aud}, {"missing.json", iss, ""}} {
		if _, err := NewVerifier(t.Context(), a[0], a[1], a[2]); err == nil {
			t.Errorf("accepted %v", a)
		}
	}
}

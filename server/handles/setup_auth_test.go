package handles

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"
)

func TestSetupCallerAllowedLocal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("CURSOR_APP_ID", "")
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/api/public/init/setup", nil)
	if !setupCallerAllowed(c) {
		t.Fatal("expected local setup to stay available when the app is not published")
	}
}

func TestSetupCallerAllowedPublishedIdentity(t *testing.T) {
	gin.SetMode(gin.TestMode)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA",
				"kid": "test",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}},
		})
	}))
	t.Cleanup(jwks.Close)
	t.Cleanup(func() {
		cursorKeysMu.Lock()
		cursorKeys = nil
		cursorKeysURL = ""
		cursorKeysUntil = time.Time{}
		cursorKeysMu.Unlock()
	})

	t.Setenv("CURSOR_APP_ID", "app_test")
	t.Setenv("CURSOR_APP_IDENTITY_ISSUER", jwks.URL)

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, cursorIdentityClaims{
		Kind: "person",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user:1",
			Issuer:    jwks.URL,
			Audience:  jwt.ClaimStrings{"app_test"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	})
	token.Header["kid"] = "test"
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/api/public/init/setup", nil)
	c.Request.RemoteAddr = "203.0.113.10:3456"
	if setupCallerAllowed(c) {
		t.Fatal("expected published setup without identity to be rejected")
	}
	c.Request.Header.Set("x-cursor-identity-v2", signed)
	if !setupCallerAllowed(c) {
		t.Fatal("expected published setup with a verified person to be allowed")
	}
}

package handles

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"
)

type cursorIdentityClaims struct {
	Kind string `json:"kind"`
	jwt.RegisteredClaims
}

type cursorJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
	Alg string `json:"alg"`
}

type cursorJWKS struct {
	Keys []cursorJWK `json:"keys"`
}

var (
	cursorKeysMu    sync.Mutex
	cursorKeys      map[string]*rsa.PublicKey
	cursorKeysUntil time.Time
	cursorKeysURL   string
)

func setupCallerAllowed(c *gin.Context) bool {
	appID := strings.TrimSpace(os.Getenv("CURSOR_APP_ID"))
	if appID == "" {
		return true
	}
	return verifyCursorIdentity(c.Request, appID) == nil
}

func verifyCursorIdentity(r *http.Request, appID string) error {
	token := strings.TrimSpace(r.Header.Get("x-cursor-identity-v2"))
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("x-cursor-identity"))
	}
	if token == "" {
		return fmt.Errorf("missing identity")
	}
	issuer := strings.TrimRight(strings.TrimSpace(os.Getenv("CURSOR_APP_IDENTITY_ISSUER")), "/")
	if issuer == "" {
		return fmt.Errorf("identity issuer unset")
	}
	claims := &cursorIdentityClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (interface{}, error) {
		if t.Method != jwt.SigningMethodRS256 {
			return nil, fmt.Errorf("unexpected signing method")
		}
		kid, _ := t.Header["kid"].(string)
		return cursorPublicKey(issuer, kid)
	})
	if err != nil || parsed == nil || !parsed.Valid {
		return fmt.Errorf("invalid identity")
	}
	if claims.Issuer != issuer {
		return fmt.Errorf("wrong issuer")
	}
	if !audienceContains(claims.Audience, appID) {
		return fmt.Errorf("wrong audience")
	}
	if claims.Kind != "" && claims.Kind != "person" {
		return fmt.Errorf("person required")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return fmt.Errorf("missing subject")
	}
	return nil
}

func audienceContains(aud jwt.ClaimStrings, appID string) bool {
	for _, item := range aud {
		if item == appID {
			return true
		}
	}
	return false
}

func cursorPublicKey(issuer, kid string) (*rsa.PublicKey, error) {
	keys, err := loadCursorKeys(issuer)
	if err != nil {
		return nil, err
	}
	if kid != "" {
		if key, ok := keys[kid]; ok {
			return key, nil
		}
		return nil, fmt.Errorf("unknown key")
	}
	if len(keys) == 1 {
		for _, key := range keys {
			return key, nil
		}
	}
	return nil, fmt.Errorf("missing key id")
}

func loadCursorKeys(issuer string) (map[string]*rsa.PublicKey, error) {
	url := issuer + "/keys"
	cursorKeysMu.Lock()
	defer cursorKeysMu.Unlock()
	if cursorKeys != nil && cursorKeysURL == url && time.Now().Before(cursorKeysUntil) {
		return cursorKeys, nil
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("keys status %d", resp.StatusCode)
	}
	var jwks cursorJWKS
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, err
	}
	keys := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, item := range jwks.Keys {
		if item.Kty != "RSA" || item.N == "" || item.E == "" {
			continue
		}
		key, err := rsaPublicKeyFromJWK(item)
		if err != nil {
			continue
		}
		kid := item.Kid
		if kid == "" {
			kid = "_"
		}
		keys[kid] = key
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no usable keys")
	}
	cursorKeys = keys
	cursorKeysURL = url
	cursorKeysUntil = time.Now().Add(5 * time.Minute)
	return keys, nil
}

func rsaPublicKeyFromJWK(item cursorJWK) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(item.N)
	if err != nil {
		return nil, err
	}
	eb, err := base64.RawURLEncoding.DecodeString(item.E)
	if err != nil {
		return nil, err
	}
	e := 0
	for _, b := range eb {
		e = e<<8 + int(b)
	}
	if e == 0 {
		return nil, fmt.Errorf("invalid exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil
}

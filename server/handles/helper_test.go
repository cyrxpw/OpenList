package handles

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/OpenListTeam/OpenList/v4/internal/conf"
	"github.com/gin-gonic/gin"
)

func TestPlistPackageURLAllowed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prevConf := conf.Conf
	prevURL := conf.URL
	conf.Conf = &conf.Config{SiteURL: "https://files.example.com"}
	conf.URL = &url.URL{Path: "/"}
	t.Cleanup(func() {
		conf.Conf = prevConf
		conf.URL = prevURL
	})

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5244/i/x.plist", nil)
	c.Request.Host = "127.0.0.1:5244"

	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{name: "relative download", raw: "/d/local/app.ipa", want: true},
		{name: "same host proxy", raw: "http://127.0.0.1:5244/p/local/app.ipa?sign=abc", want: true},
		{name: "site url download", raw: "https://files.example.com/d/local/app.ipa", want: true},
		{name: "external url", raw: "https://evil.example/app.ipa", want: false},
		{name: "javascript url", raw: "javascript:alert(1)", want: false},
		{name: "other local path", raw: "http://127.0.0.1:5244/api/me", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := url.Parse(tc.raw)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.raw, err)
			}
			if got := plistPackageURLAllowed(c, parsed); got != tc.want {
				t.Fatalf("plistPackageURLAllowed(%q)=%v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestPlistRejectsExternalPackageURL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prevConf := conf.Conf
	conf.Conf = &conf.Config{}
	t.Cleanup(func() { conf.Conf = prevConf })

	encoded := url.PathEscape("https://evil.example/app.ipa") + "/" + url.PathEscape("Demo")
	payload := strings.NewReplacer("+", "-", "/", "_", "=", ".").Replace(base64.StdEncoding.EncodeToString([]byte(encoded)))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "link_name", Value: payload + ".plist"}}
	c.Request = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5244/i/"+payload+".plist", nil)
	c.Request.Host = "127.0.0.1:5244"

	Plist(c)
	if !strings.Contains(w.Body.String(), "invalid package url") {
		t.Fatalf("expected invalid package url rejection, status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestPlistAllowsLocalDownloadURL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prevConf := conf.Conf
	conf.Conf = &conf.Config{}
	t.Cleanup(func() { conf.Conf = prevConf })

	encoded := url.PathEscape("http://127.0.0.1:5244/d/local/app.ipa") + "/" + url.PathEscape("Demo")
	payload := strings.NewReplacer("+", "-", "/", "_", "=", ".").Replace(base64.StdEncoding.EncodeToString([]byte(encoded)))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "link_name", Value: payload + ".plist"}}
	c.Request = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5244/i/"+payload+".plist", nil)
	c.Request.Host = "127.0.0.1:5244"

	Plist(c)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "software-package") || !strings.Contains(w.Body.String(), "http://127.0.0.1:5244/d/local/app.ipa") {
		t.Fatalf("expected local package plist, status=%d body=%s", w.Code, w.Body.String())
	}
}

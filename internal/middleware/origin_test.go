package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSameOrigin(t *testing.T) {
	h := SameOrigin("https://auth.example.com", "/oauth/")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for _, tt := range []struct {
		name, method, path, site, origin, host string
		want                                   int
	}{
		{"own form", "POST", "/login", "same-origin", "https://auth.example.com", "auth.example.com", 200},
		{"other subdomain", "POST", "/login", "same-site", "https://app.example.com", "auth.example.com", 403},
		{"other site", "POST", "/logout", "cross-site", "https://evil.com", "auth.example.com", 403},
		{"old browser, other site", "POST", "/logout", "", "https://evil.com", "auth.example.com", 403},
		{"sandboxed page", "POST", "/login", "cross-site", "null", "auth.example.com", 403},
		{"proxy that changes the host", "POST", "/login", "", "https://auth.example.com", "gatekeeper:8282", 200},
		{"over the local address", "POST", "/login", "", "http://192.168.1.4:8282", "192.168.1.4:8282", 200},
		{"not a browser", "POST", "/oauth/token", "", "", "auth.example.com", 200},
		{"app in a browser", "POST", "/oauth/token", "cross-site", "https://app.other.com", "auth.example.com", 200},
		{"link", "GET", "/login", "cross-site", "", "auth.example.com", 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "http://"+tt.host+tt.path, nil)
			if tt.site != "" {
				req.Header.Set("Sec-Fetch-Site", tt.site)
			}
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

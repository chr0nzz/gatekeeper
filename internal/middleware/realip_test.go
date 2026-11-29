package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestTrustedRealIP(t *testing.T) {
	tests := []struct {
		name   string
		peer   string
		header map[string]string
		want   string
	}{
		{
			name:   "client X-Real-IP is ignored",
			peer:   "172.18.0.2:4000",
			header: map[string]string{"X-Real-IP": "203.0.113.10", "X-Forwarded-For": "198.51.100.9"},
			want:   "198.51.100.9:0",
		},
		{
			name:   "X-Real-IP alone does not change the address",
			peer:   "172.18.0.2:4000",
			header: map[string]string{"X-Real-IP": "203.0.113.10"},
			want:   "172.18.0.2:4000",
		},
		{
			name:   "rightmost public forwarded address wins",
			peer:   "172.18.0.2:4000",
			header: map[string]string{"X-Forwarded-For": "203.0.113.10, 198.51.100.9, 172.18.0.1"},
			want:   "198.51.100.9:0",
		},
		{
			name:   "Cloudflare edge vouches for the client",
			peer:   "172.18.0.2:4000",
			header: map[string]string{"X-Forwarded-For": "203.0.113.10, 198.51.100.9, 104.16.0.1", "CF-Connecting-IP": "198.51.100.9"},
			want:   "198.51.100.9:0",
		},
		{
			name:   "Cloudflare edge over IPv6 vouches for the client",
			peer:   "172.18.0.2:4000",
			header: map[string]string{"X-Forwarded-For": "2606:4700::1", "CF-Connecting-IP": "2001:db8::9"},
			want:   "[2001:db8::9]:0",
		},
		{
			name:   "CF-Connecting-IP from outside Cloudflare is ignored",
			peer:   "172.18.0.2:4000",
			header: map[string]string{"X-Forwarded-For": "198.51.100.9", "CF-Connecting-IP": "203.0.113.10"},
			want:   "198.51.100.9:0",
		},
		{
			name:   "Cloudflare edge without a valid client header stays the edge",
			peer:   "172.18.0.2:4000",
			header: map[string]string{"X-Forwarded-For": "104.16.0.1", "CF-Connecting-IP": "not-an-ip"},
			want:   "104.16.0.1:0",
		},
		{
			name:   "public peer cannot set forwarding headers",
			peer:   "198.51.100.9:4000",
			header: map[string]string{"X-Real-IP": "203.0.113.10", "X-Forwarded-For": "203.0.113.10"},
			want:   "198.51.100.9:4000",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			handler := TrustedRealIP(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.RemoteAddr
			}))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.peer
			for k, v := range tt.header {
				req.Header.Set(k, v)
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)
			if got != tt.want {
				t.Fatalf("RemoteAddr = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTrustedProxies(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("fd00::/64")}
	for _, tt := range []struct {
		name, peer string
		forwarded  []string
		want       string
	}{
		{"listed proxy", "10.0.0.2:1", []string{"198.51.100.9"}, "198.51.100.9:0"},
		{"mapped address of a listed proxy", "[::ffff:10.0.0.2]:1", []string{"198.51.100.9"}, "198.51.100.9:0"},
		{"private peer that is not listed", "10.0.0.3:1", []string{"198.51.100.9"}, "10.0.0.3:1"},
		{"listed public proxy is passed over", "10.0.0.2:1", []string{"192.0.2.1, 198.51.100.9, 203.0.113.7"}, "198.51.100.9:0"},
		{"private client behind a listed proxy", "10.0.0.2:1", []string{"198.51.100.9, 192.168.1.4"}, "192.168.1.4:0"},
		{"header sent in two lines", "10.0.0.2:1", []string{"192.0.2.1", "198.51.100.9"}, "198.51.100.9:0"},
		{"broken entry", "10.0.0.2:1", []string{"192.0.2.1, junk"}, "10.0.0.2:1"},
		{"IPv6 proxy", "[fd00::1]:1", []string{"2001:db8::5"}, "[2001:db8::5]:0"},
		{"no header", "10.0.0.2:1", nil, "10.0.0.2:1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			handler := TrustedRealIP(proxies)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.RemoteAddr }))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.peer
			req.Header["X-Forwarded-For"] = tt.forwarded
			handler.ServeHTTP(httptest.NewRecorder(), req)
			if got != tt.want {
				t.Errorf("RemoteAddr = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestForwardedLinesAreJoinedWithoutAList(t *testing.T) {
	got := ""
	handler := TrustedRealIP(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.RemoteAddr }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "172.18.0.2:1"
	req.Header["X-Forwarded-For"] = []string{"192.0.2.1", "198.51.100.9"}
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if got != "198.51.100.9:0" {
		t.Errorf("RemoteAddr = %q, want the last line", got)
	}
}

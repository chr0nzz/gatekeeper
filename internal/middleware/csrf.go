package middleware

import (
	"context"
	"net/http"
	"net/url"

	"github.com/chr0nzz/gatekeeper/internal/auth"
)

// CSRFCookie can only be set by GateKeeper's own host.
const CSRFCookie = "__Host-gk_csrf"

type csrfKey struct{}

// CSRF issues a cookie-based CSRF token and exposes it on the request context.
func CSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := ""
		if c, err := r.Cookie(CSRFCookie); err == nil && c.Value != "" {
			token = c.Value
		} else {
			if t, err := auth.RandomTokenExport(16); err == nil {
				token = t
				http.SetCookie(w, &http.Cookie{
					Name:     CSRFCookie,
					Value:    token,
					Path:     "/",
					HttpOnly: true,
					Secure:   true,
					SameSite: http.SameSiteLaxMode,
				})
			}
		}
		ctx := context.WithValue(r.Context(), csrfKey{}, token)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// SameOrigin refuses requests that change something when a browser sends them from another site.
func SameOrigin(ownURL string, bypass ...string) func(http.Handler) http.Handler {
	p := http.NewCrossOriginProtection()
	if u, err := url.Parse(ownURL); err == nil && u.Host != "" {
		p.AddTrustedOrigin(u.Scheme + "://" + u.Host)
	}
	for _, pattern := range bypass {
		p.AddInsecureBypassPattern(pattern)
	}
	return p.Handler
}

// CSRFToken returns the CSRF token for the current request.
func CSRFToken(r *http.Request) string {
	token, _ := r.Context().Value(csrfKey{}).(string)
	return token
}

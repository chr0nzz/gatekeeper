package oidc

import (
	"context"
	"net/http"

	"github.com/chr0nzz/gatekeeper/internal/auth"
)

const browserCookie = "__Host-gk_oidc"

type browserKey struct{}

// WithBrowser ties authorization requests made or read with the context to one browser.
func WithBrowser(ctx context.Context, browser string) context.Context {
	return context.WithValue(ctx, browserKey{}, browser)
}

// Browser returns the stored form of the cookie that names the browser an app sign-in started in.
func Browser(r *http.Request) string {
	c, err := r.Cookie(browserCookie)
	if err != nil || c.Value == "" {
		return ""
	}
	return auth.HashToken(c.Value)
}

// BindBrowser gives the browser a cookie and passes it on to the authorization endpoints.
func BindBrowser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := ""
		if c, err := r.Cookie(browserCookie); err == nil {
			value = c.Value
		}
		if value == "" && r.Method == http.MethodPost && r.ParseForm() == nil {
			http.Redirect(w, r, r.URL.Path+"?"+r.Form.Encode(), http.StatusSeeOther)
			return
		}
		if value == "" {
			token, err := auth.RandomTokenExport(32)
			if err != nil {
				http.Error(w, "Internal error", http.StatusInternalServerError)
				return
			}
			value = token
		}
		http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600})
		next.ServeHTTP(w, r.WithContext(WithBrowser(r.Context(), auth.HashToken(value))))
	})
}

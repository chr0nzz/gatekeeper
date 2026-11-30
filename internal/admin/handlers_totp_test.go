package admin

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/pquerna/otp/totp"
)

const adminTestPassword = "correct-horse-battery-staple"

func adminTOTPCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func enrollAdminTOTP(t *testing.T, a *adminHarness, cookie *http.Cookie) (string, []string) {
	t.Helper()
	key, err := auth.GenerateSecret(adminTOTPIssuer, "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	rec := a.postForm("/account/totp/enroll", url.Values{"secret": {key.Secret()}, "code": {adminTOTPCode(t, key.Secret())}}, cookie)
	codes := regexp.MustCompile(`>([0-9A-Za-z]{2}(?:-[0-9A-Za-z]{2}){4})</code>`).FindAllStringSubmatch(rec.Body.String(), -1)
	if len(codes) != 8 {
		t.Fatalf("enroll showed %d recovery codes, want 8", len(codes))
	}
	var out []string
	for _, c := range codes {
		out = append(out, c[1])
	}
	return key.Secret(), out
}

func adminPasswordLogin(t *testing.T, a *adminHarness) *http.Cookie {
	t.Helper()
	rec := a.postForm("/login", url.Values{"email": {"admin@example.com"}, "password": {adminTestPassword}})
	if adminLocation(rec) != "/login/totp" {
		t.Fatalf("password login went to %q, want /login/totp", adminLocation(rec))
	}
	var pending *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == adminCookieName {
			t.Fatal("password alone issued an admin session")
		}
		if c.Name == adminPendingCookieName {
			pending = c
		}
	}
	if pending == nil {
		t.Fatal("no pending cookie")
	}
	return pending
}

func hasAdminSession(rec *http.Response) bool {
	for _, c := range rec.Cookies() {
		if c.Name == adminCookieName && c.Value != "" {
			return true
		}
	}
	return false
}

func TestAdminTOTPLogin(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	secret, codes := enrollAdminTOTP(t, a, cookie)

	pending := adminPasswordLogin(t, a)
	if rec := a.get("/", pending); adminLocation(rec) != "/login" {
		t.Fatalf("pending cookie reached the panel: %d %q", rec.Code, adminLocation(rec))
	}
	if rec := a.get("/", &http.Cookie{Name: adminCookieName, Value: pending.Value}); adminLocation(rec) != "/login" {
		t.Fatal("the pending token works as a session")
	}
	if rec := a.get("/login/totp", pending); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="code"`) {
		t.Fatalf("code page = %d", rec.Code)
	}
	if rec := a.postForm("/login/totp", url.Values{"code": {"abcdef"}}, pending); hasAdminSession(rec.Result()) {
		t.Fatal("a wrong code signed in")
	}
	code := adminTOTPCode(t, secret)
	if rec := a.postForm("/login/totp", url.Values{"code": {code}}, pending); !hasAdminSession(rec.Result()) {
		t.Fatalf("the right code did not sign in: %s", rec.Body.String())
	}
	if rec := a.postForm("/login/totp", url.Values{"code": {codes[0]}}, pending); hasAdminSession(rec.Result()) {
		t.Fatal("a finished pending login was reused")
	}

	pending = adminPasswordLogin(t, a)
	if rec := a.postForm("/login/totp", url.Values{"code": {code}}, pending); hasAdminSession(rec.Result()) {
		t.Fatal("an authenticator code was replayed")
	}
	if rec := a.postForm("/login/totp", url.Values{"code": {codes[0]}}, pending); !hasAdminSession(rec.Result()) {
		t.Fatal("a recovery code did not sign in")
	}
	pending = adminPasswordLogin(t, a)
	if rec := a.postForm("/login/totp", url.Values{"code": {codes[0]}}, pending); hasAdminSession(rec.Result()) {
		t.Fatal("a recovery code worked twice")
	}
}

func TestAdminTOTPPendingLoginExpires(t *testing.T) {
	a := newAdminHarness(t)
	_, codes := enrollAdminTOTP(t, a, a.signIn(t))
	pending := adminPasswordLogin(t, a)
	a.db.Exec(`UPDATE admin_pending_totp SET expires_at=1`)
	if rec := a.postForm("/login/totp", url.Values{"code": {codes[0]}}, pending); adminLocation(rec) != "/login" {
		t.Fatal("an expired pending login was accepted")
	}
}

func TestAdminTOTPLocksOut(t *testing.T) {
	a := newAdminHarness(t)
	_, codes := enrollAdminTOTP(t, a, a.signIn(t))
	pending := adminPasswordLogin(t, a)
	for range 5 {
		a.postForm("/login/totp", url.Values{"code": {"abcdef"}}, pending)
	}
	if rec := a.postForm("/login/totp", url.Values{"code": {codes[0]}}, pending); hasAdminSession(rec.Result()) {
		t.Fatal("no lockout after five wrong codes")
	}
}

func TestAdminTOTPDisableAndPasswordChange(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	_, codes := enrollAdminTOTP(t, a, cookie)

	if body := a.get("/account/password", cookie).Body.String(); !strings.Contains(body, `name="totp_code"`) {
		t.Fatal("password form has no code field")
	}
	form := url.Values{"current_password": {adminTestPassword}, "new_password": {"another-long-password"}, "confirm_password": {"another-long-password"}}
	if rec := a.postForm("/account/password", form, cookie); adminLocation(rec) != "" {
		t.Fatal("password changed without a code")
	}
	form.Set("totp_code", codes[0])
	if rec := a.postForm("/account/password", form, cookie); adminLocation(rec) != "/account?success=password" {
		t.Fatalf("password change with a code = %d", rec.Code)
	}
	a.postForm("/account/totp/disable", url.Values{"code": {"abcdef"}}, cookie)
	if on, _ := a.h.totp.Enabled(context.Background(), "admin:"+a.adminID); !on {
		t.Fatal("a wrong code removed the authenticator")
	}
	if rec := a.postForm("/account/totp/disable", url.Values{"code": {codes[1]}}, cookie); adminLocation(rec) != "/account?success=totp_removed" {
		t.Fatalf("disable = %d", rec.Code)
	}
	if rec := a.postForm("/login", url.Values{"email": {"admin@example.com"}, "password": {"another-long-password"}}); !hasAdminSession(rec.Result()) {
		t.Fatal("password sign-in failed after removing the authenticator")
	}
}

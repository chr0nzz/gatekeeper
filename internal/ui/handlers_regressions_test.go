package ui

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"
)

type fakeSocialProvider struct{}

func (fakeSocialProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{"id":"attacker","email":"attacker@evil.com","verified_email":true}`
	if strings.Contains(r.URL.Path, "token") {
		body = `{"access_token":"x"}`
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == "gk_session" {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func socialLinkCallback(u *uiHarness, userID string, session *http.Cookie) *httptest.ResponseRecorder {
	return u.get("/auth/social/google/callback?state=s&code=c", session,
		&http.Cookie{Name: "__Host-gk_oauth_state", Value: "s"}, &http.Cookie{Name: "__Host-gk_oauth_link", Value: userID})
}

func TestSocialLinkNeedsAFinishedSignIn(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = fakeSocialProvider{}
	t.Cleanup(func() { http.DefaultTransport = old })

	u := newUIHarness(t)
	id := u.addUser(t, "victim@example.com", "")
	u.users.SetPasswordless(context.Background(), id, true)
	u.set(t, "social_google_enabled", "1")
	u.set(t, "social_google_client_id", "c")
	u.set(t, "social_google_client_secret", "s")

	links := func() (n int) {
		u.db.QueryRow(`SELECT COUNT(*) FROM social_accounts WHERE user_id=?`, id).Scan(&n)
		return n
	}
	pendingOTP := sessionCookie(t, u.postForm("/login", url.Values{"email": {"victim@example.com"}}))
	pendingTOTP := secPendingCookie(t, u, id, auth.SessionData{UserID: id, PendingTOTP: true})
	for want, c := range map[string]*http.Cookie{"/login/otp": pendingOTP, "/login/totp": pendingTOTP} {
		if rec := socialLinkCallback(u, id, c); location(rec) != want {
			t.Errorf("callback went to %q, want %q", location(rec), want)
		}
		if rec := u.get("/auth/social/google/begin?link=1", c); location(rec) != want {
			t.Errorf("begin went to %q, want %q", location(rec), want)
		}
	}
	if links() != 0 {
		t.Fatal("an unfinished sign-in linked a social account")
	}
	full := u.signIn(t, id)
	if rec := u.get("/auth/social/google/begin?link=1", full); !strings.HasPrefix(location(rec), "https://accounts.google.com/") {
		t.Errorf("begin for a signed-in user went to %q", location(rec))
	}
	if socialLinkCallback(u, "someone-else", full); links() != 0 {
		t.Fatal("a link started by one account was finished on another")
	}
	socialLinkCallback(u, id, full)
	if links() != 1 {
		t.Fatal("a signed-in user could not link")
	}
}

func TestSocialDisconnectOnlyOwnAccount(t *testing.T) {
	u := newUIHarness(t)
	victim := u.addUser(t, "victim@example.com", "correct-horse-battery")
	other := u.addUser(t, "other@example.com", "correct-horse-battery")
	u.h.socialAccounts.Create(context.Background(), victim, "google", "g", "victim@example.com")
	linked, _ := u.h.socialAccounts.ListByUser(context.Background(), victim)

	u.postForm("/social/"+linked[0].ID+"/disconnect", nil, u.signIn(t, other))
	if u.h.socialAccounts.CountByUser(context.Background(), victim) != 1 || u.auditCount("social.unlinked") != 0 {
		t.Fatal("another user unlinked the account")
	}
	u.postForm("/social/"+linked[0].ID+"/disconnect", nil, u.signIn(t, victim))
	if u.h.socialAccounts.CountByUser(context.Background(), victim) != 0 {
		t.Fatal("the owner could not unlink")
	}
}

func TestInviteCreatesOneAccount(t *testing.T) {
	u := newUIHarness(t)
	token, err := u.h.invites.Create(context.Background(), "", "", "admin", 7)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, email := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		wg.Go(func() {
			u.postForm("/register", url.Values{"invite_token": {token}, "email": {email}, "password": {"correct-horse-battery"}, "confirm_password": {"correct-horse-battery"}})
		})
	}
	wg.Wait()
	var n int
	u.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	if n != 1 {
		t.Fatalf("one invite created %d accounts", n)
	}
}

func grantAccess(t *testing.T, u *uiHarness, id string) func() int {
	t.Helper()
	u.h.trustedDevices.Trust(newRecorder(), newGetRequest("/"), id)
	future := time.Now().Add(time.Hour).Unix()
	if _, err := u.db.Exec(`INSERT INTO oidc_tokens (id, auth_request_id, client_id, user_id, access_token, refresh_token, scopes, created_at, access_expires, refresh_expires)
		VALUES ('t','a','c',?,'at','rt','[]',1,?,?)`, id, future, future); err != nil {
		t.Fatal(err)
	}
	return func() (n int) {
		u.db.QueryRow(`SELECT (SELECT COUNT(*) FROM trusted_devices) + (SELECT COUNT(*) FROM oidc_tokens)`).Scan(&n)
		return n
	}
}

func TestPasswordResetAndChangeRevokeAccess(t *testing.T) {
	const old, next = "correct-horse-battery", "another-horse-battery"
	t.Run("reset", func(t *testing.T) {
		u := newUIHarness(t)
		id := u.addUser(t, "a@example.com", old)
		left := grantAccess(t, u, id)
		token, _ := u.h.resetStore.IssueToken(context.Background(), id)
		rec := u.postForm("/reset-password", url.Values{"token": {token}, "password": {next}, "confirm": {next}})
		if left() != 0 {
			t.Fatal("reset left access behind")
		}
		if !strings.Contains(u.get(location(rec)).Body.String(), "Password reset. Sign in") {
			t.Fatal("login page did not confirm the reset")
		}
	})
	t.Run("change", func(t *testing.T) {
		u := newUIHarness(t)
		id := u.addUser(t, "a@example.com", old)
		left := grantAccess(t, u, id)
		cookie := u.signIn(t, id)
		u.postForm("/profile/password", url.Values{"current_password": {old}, "new_password": {next}, "confirm_password": {next}}, cookie)
		if left() != 0 {
			t.Fatal("change left access behind")
		}
		if u.get("/", cookie).Code != http.StatusOK {
			t.Fatal("the current session was ended")
		}
	})
}

func TestForcedPasswordChange(t *testing.T) {
	const old, next = "correct-horse-battery", "another-horse-battery"
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", old)
	u.db.Exec(`UPDATE users SET force_password_change=1 WHERE id=?`, id)
	if _, err := u.db.Exec(`INSERT INTO oidc_auth_requests (id, browser, client_id, redirect_uri, state, nonce, scopes, code_challenge, code_challenge_method, response_type, created_at, expires_at)
		VALUES ('req','`+auth.HashToken(testBrowserValue)+`','app','https://app.example.com/cb','','','[]','','','code',1,?)`, time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	u.db.Exec(`INSERT INTO oidc_clients (id, client_id, client_secret, redirect_uris, name, created_at) VALUES ('c','app','x','[]','App',0)`)
	cookie := secPendingCookie(t, u, id, auth.SessionData{UserID: id, OIDCRequestID: "req"})

	for _, path := range []string{"/", "/register/passkey", "/profile/totp/enroll"} {
		if rec := u.get(path, cookie); location(rec) != forcedPasswordPath {
			t.Errorf("GET %s went to %q", path, location(rec))
		}
	}
	if rec := u.get("/profile/password", cookie); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Set a new") {
		t.Fatalf("password page = %d", rec.Code)
	}
	form := url.Values{"current_password": {old}, "new_password": {next}, "confirm_password": {next}}
	if rec := u.postForm("/profile/password", form, cookie); location(rec) != "/authorize/callback?id=req" {
		t.Fatalf("change went to %q, want the app sign-in", location(rec))
	}
	if u.get("/", cookie).Code != http.StatusOK {
		t.Fatal("home is still blocked")
	}
}

func TestPendingRegistrationNoticeAndMixedCaseEmail(t *testing.T) {
	u := newUIHarness(t)
	u.set(t, "registration_mode", "approval")
	if !strings.Contains(u.get("/register?pending=1").Body.String(), "look at it") {
		t.Error("pending notice missing")
	}
	u.addUser(t, "Mixed@Example.com", "correct-horse-battery")
	if rec := u.postForm("/login", url.Values{"email": {"mixed@example.com"}, "password": {"correct-horse-battery"}}); location(rec) != "/login/otp" {
		t.Errorf("mixed-case user login went to %q", location(rec))
	}
}

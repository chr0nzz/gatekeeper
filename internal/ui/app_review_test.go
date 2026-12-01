package ui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type lateBody struct {
	before func()
	rest   io.Reader
	once   sync.Once
}

func (l *lateBody) Read(p []byte) (int, error) {
	l.once.Do(l.before)
	return l.rest.Read(p)
}

func (u *uiHarness) apiLate(path, token, body string, before func()) int {
	req := httptest.NewRequest(http.MethodPost, path, &lateBody{before: before, rest: strings.NewReader(body)})
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	u.router.ServeHTTP(rec, req)
	return rec.Code
}

func (u *uiHarness) beginQR(t *testing.T) (string, *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	u.router.ServeHTTP(rec, newPostRequest("/login/qr/begin", nil))
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == qrBindingCookie {
			return out["token"], c
		}
	}
	t.Fatal("no binding cookie")
	return "", nil
}

func (u *uiHarness) pollQR(token string, cookie *http.Cookie) string {
	var out map[string]string
	json.Unmarshal(u.get("/login/qr/poll?token="+token, cookie).Body.Bytes(), &out)
	return out["status"]
}

func TestAppRequestDoesNotOutliveRevocation(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	qr, cookie := u.beginQR(t)
	u.apiLate("/app/api/qr/approve", token, `{"token":"`+qr+`"}`, func() { u.sessions.RevokeAll(context.Background(), id) })
	if status := u.pollQR(qr, cookie); status == "approved" {
		t.Error("a request held open across a revocation signed a browser in")
	}
}

func TestQRApprovalEndsWithItsSession(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	qr, cookie := u.beginQR(t)
	u.api(t, http.MethodPost, "/app/api/qr/approve", token, map[string]string{"token": qr})
	u.api(t, http.MethodPost, "/app/api/logout", token, nil)
	if status := u.pollQR(qr, cookie); status == "approved" {
		t.Error("an approval outlived the session that gave it")
	}
}

func TestQRSignInKeepsTheAge(t *testing.T) {
	started := time.Now().Add(-48 * time.Hour).Unix()
	for _, how := range []string{"app", "web"} {
		t.Run(how, func(t *testing.T) {
			u := newUIHarness(t)
			id := u.addUser(t, "a@example.com", "password-one")
			token := u.appToken(t, id)
			web := u.signIn(t, id)
			u.db.Exec(`UPDATE sessions SET created_at=?`, started)
			qr, cookie := u.beginQR(t)
			if how == "app" {
				u.api(t, http.MethodPost, "/app/api/qr/approve", token, map[string]string{"token": qr})
			} else {
				u.postForm("/login/qr/approve", url.Values{"token": {qr}}, web)
			}
			if status := u.pollQR(qr, cookie); status != "approved" {
				t.Fatalf("poll: %s", status)
			}
			var newer int
			u.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE created_at!=?`, started).Scan(&newer)
			if newer != 0 {
				t.Error("the longest session was extended")
			}
		})
	}
}

func TestAppOpenLinkIsUsedUpWhenAlreadySignedIn(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	_, out := u.api(t, http.MethodPost, "/app/api/open", u.appToken(t, id), map[string]string{"kind": "passkey"})
	link, _ := url.Parse(out["url"].(string))
	if loc := location(u.get(link.RequestURI(), u.signIn(t, id))); loc != "/register/passkey" {
		t.Fatalf("first use: %q", loc)
	}
	if loc := location(u.postForm("/app/open", link.Query())); loc != "" {
		t.Errorf("the link still signs in: %q", loc)
	}
}

func TestNoSignUpDuringAppSignIn(t *testing.T) {
	u := newUIHarness(t)
	u.set(t, "registration_mode", "open")
	rec := u.get(appAuthorizeURL(testChallenge(), testState))
	cookies := rec.Result().Cookies()
	if strings.Contains(u.get("/login?social_err=failed", cookies...).Body.String(), "Make an account") {
		t.Error("the sign-in page offers sign-up")
	}
	if u.get("/register", cookies...).Code == http.StatusOK {
		t.Error("the sign-up page opens")
	}
	if u.get("/register").Code != http.StatusOK {
		t.Error("sign-up is gone for everyone")
	}
}

func TestPasswordGuessesAreCountedBeforeTheyAreChecked(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	var wg sync.WaitGroup
	var mu sync.Mutex
	checked := 0
	for range loginMaxFails + 12 {
		wg.Go(func() {
			_, out := u.api(t, http.MethodPost, "/app/api/password", token, map[string]string{"current": "nope", "new": "a-much-longer-password"})
			if out["error"] == "Current password is incorrect" {
				mu.Lock()
				checked++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if checked > loginMaxFails {
		t.Errorf("%d guesses were checked, at most %d allowed", checked, loginMaxFails)
	}
	_, out := u.api(t, http.MethodPost, "/app/api/password", u.appToken(t, id), map[string]string{"current": "password-one", "new": "a-much-longer-password"})
	if out["ok"] != true {
		t.Errorf("another session of the same person is blocked: %v", out)
	}
	if u.auditCount("password.change_refused") == 0 {
		t.Error("wrong guesses are not in the log")
	}
}

func TestAppPairingRefusedOnThePhone(t *testing.T) {
	u := newUIHarness(t)
	cookie := u.signIn(t, u.addUser(t, "a@example.com", "password-one"))
	token := u.pairing(t, cookie)
	_, claim := u.api(t, http.MethodPost, "/app/api/pair", "", map[string]string{"token": token})
	say := func(answer string) (int, map[string]any) {
		return u.api(t, http.MethodPost, "/app/api/pair/poll", "", map[string]any{"secret": claim["secret"], "answer": answer})
	}
	if status, _ := say("yes"); status != http.StatusBadRequest {
		t.Errorf("the phone signed in before the web page said yes: %d", status)
	}
	u.postForm("/devices/add/answer", url.Values{"token": {token}, "answer": {"yes"}}, cookie)
	say("no")
	if status, out := say("yes"); status != http.StatusBadRequest || out["token"] != nil {
		t.Errorf("signed in after No: %d %v", status, out)
	}
}

func TestWebRequestDoesNotOutliveRevocation(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	cookie := u.signIn(t, id)
	form := url.Values{"csrf_token": {"c"}, "display_name": {"Mallory"}}
	req := httptest.NewRequest(http.MethodPost, "/profile/name", &lateBody{before: func() { u.sessions.RevokeAll(context.Background(), id) }, rest: strings.NewReader(form.Encode())})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "__Host-gk_csrf", Value: "c"})
	req.AddCookie(cookie)
	u.router.ServeHTTP(newRecorder(), req)
	if user, _ := u.users.GetByID(context.Background(), id); user.DisplayName == "Mallory" {
		t.Error("a held-open request changed the name after the revocation")
	}
}

func TestPasswordIsNotReplacedTwice(t *testing.T) {
	u := newUIHarness(t)
	ctx := context.Background()
	id := u.addUser(t, "a@example.com", "password-one")
	old, _ := u.users.GetByID(ctx, id)
	if err := u.users.SetPassword(ctx, id, "owner-hash", false); err != nil {
		t.Fatal(err)
	}
	if saved, err := u.users.ReplacePassword(ctx, id, old.PasswordHash, "late-hash"); err != nil || saved {
		t.Errorf("a late change replaced the new password: %v %v", saved, err)
	}
}

func TestRevocationSurvivesADisconnect(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	cookie := u.signIn(t, id)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if err := u.sessions.RevokeAll(gone, id); err != nil {
		t.Fatal(err)
	}
	if u.get("/security", cookie).Code == http.StatusOK {
		t.Error("still signed in")
	}
}

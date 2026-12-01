package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/pquerna/otp/totp"
)

func TestRegistrationNeedsTheEmailedCode(t *testing.T) {
	u := newUIHarness(t)
	u.set(t, "registration_mode", "open")
	rec := u.postForm("/register", uiAcctRegisterForm("new@example.com", "a-perfectly-fine-secret"))
	session := sessionCookie(t, rec)
	if loc := location(u.get("/", session)); loc != "/login/otp" {
		t.Fatalf("home before the code went to %q", loc)
	}
	user, _ := u.users.GetByEmail(context.Background(), "new@example.com")
	u.db.Exec(`DELETE FROM otps`)
	code, _ := u.otps.Issue(context.Background(), user.ID, auth.OTPAfterPassword)
	u.postForm("/login/otp", url.Values{"code": {code}}, session)
	if u.get("/", session).Code != http.StatusOK {
		t.Fatal("the code did not sign the new user in")
	}

	for _, email := range []string{"x", "a@b, c@d.com", "A B <x@example.com>", "x@", "x@example.com\r\nBcc: y@example.com"} {
		u.postForm("/register", uiAcctRegisterForm(email, "a-perfectly-fine-secret"))
	}
	if n := uiAcctCountUsers(t, u, "new@example.com"); n != 1 {
		t.Fatal("the user was lost")
	}
	var total int
	u.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&total)
	if total != 1 {
		t.Fatalf("%d users, want only the valid address", total)
	}
}

func TestRegistrationFollowsAllowedDomains(t *testing.T) {
	u := newUIHarness(t)
	u.set(t, "registration_mode", "open")
	u.set(t, "allowed_email_domains", "corp.example")
	session := sessionCookie(t, u.postForm("/register", uiAcctRegisterForm("new@example.com", "a-perfectly-fine-secret")))
	user, _ := u.users.GetByEmail(context.Background(), "new@example.com")
	u.db.Exec(`DELETE FROM otps`)
	code, _ := u.otps.Issue(context.Background(), user.ID, auth.OTPAfterPassword)
	if loc := location(u.postForm("/login/otp", url.Values{"code": {code}}, session)); !strings.Contains(loc, "domain_not_allowed") {
		t.Fatalf("a domain that is not allowed went to %q", loc)
	}
}

func TestRegistrationWithBrokenEmailKeepsTheAccount(t *testing.T) {
	u := newUIHarness(t)
	u.set(t, "registration_mode", "open")
	*u.smtpPort = 1
	rec := u.postForm("/register", uiAcctRegisterForm("new@example.com", "a-perfectly-fine-secret"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Your account is ready") {
		t.Fatalf("register = %d", rec.Code)
	}
	if uiAuthCookie(rec, "gk_session") != nil {
		t.Fatal("a session was started without a code")
	}
}

func TestUnknownRegistrationModeIsClosedForSocial(t *testing.T) {
	for mode, want := range map[string]string{"closed": "no_account", "": "no_account", "Open": "no_account"} {
		old := http.DefaultTransport
		http.DefaultTransport = fakeSocialProvider{}
		u := newUIHarness(t)
		u.set(t, "registration_mode", mode)
		u.set(t, "social_google_client_id", "c")
		u.set(t, "social_google_client_secret", "s")
		rec := u.get("/auth/social/google/callback?state=s&code=c", &http.Cookie{Name: "__Host-gk_oauth_state", Value: "s"})
		http.DefaultTransport = old
		if !strings.Contains(location(rec), want) {
			t.Errorf("mode %q went to %q", mode, location(rec))
		}
	}
}

func TestAskingForCodesDoesNotBlockPasswordSignIn(t *testing.T) {
	ctx := context.Background()
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	u.users.SetPasswordless(ctx, id, true)
	session := sessionCookie(t, u.postForm("/login", url.Values{"email": {"a@example.com"}, "login_mode": {"passwordless"}}))
	for range 3 {
		u.postForm("/login", url.Values{"email": {"a@example.com"}, "login_mode": {"passwordless"}})
	}
	for range 6 {
		u.postForm("/login/otp", url.Values{"code": {"000000"}}, session)
	}
	if loc := location(u.postForm("/login", url.Values{"email": {"a@example.com"}, "password": {"correct-horse-battery"}})); loc != "/login/otp" {
		t.Fatalf("password sign-in went to %q", loc)
	}
}

func TestCodeRequestsCountAgainstTheAddress(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "")
	u.users.SetPasswordless(context.Background(), id, true)
	for range loginMaxFails {
		u.postForm("/login", url.Values{"email": {"a@example.com"}})
		u.db.Exec(`DELETE FROM otps`)
	}
	if rec := u.postForm("/login", url.Values{"email": {"a@example.com"}}); !strings.Contains(rec.Body.String(), "Too many login attempts") {
		t.Fatal("code requests are not limited")
	}
}

func TestDisabledUserCannotUseTheirSession(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	session := u.signIn(t, id)
	begun := uiQRBegin(t, u, "")
	u.db.Exec(`UPDATE users SET disabled=1`)
	for _, path := range []string{"/", "/security", "/profile", "/login/qr/approve?token=" + begun.token} {
		if loc := location(u.get(path, session)); !strings.HasPrefix(loc, "/login") {
			t.Errorf("%s went to %q", path, loc)
		}
	}
	u.postForm("/login/qr/approve", url.Values{"token": {begun.token}}, session)
	if uiQRTokenStatus(t, u, begun.token) != "pending" {
		t.Error("a disabled user approved a QR sign-in")
	}
}

func TestRevokingEndsEveryWayIn(t *testing.T) {
	ctx := context.Background()
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	session := u.signIn(t, id)
	_, sessID, _ := u.sessions.Get(func() *http.Request { r := newGetRequest("/"); r.AddCookie(session); return r }())
	token, err := u.handoff.Create(ctx, id, sessID, "app.example.net")
	if err != nil {
		t.Fatal(err)
	}
	begun := uiQRBegin(t, u, "")
	uiQRApprove(t, u, begun.token, id)
	u.h.revokeUserAccess(ctx, id, "")
	if _, _, err := u.handoff.Redeem(ctx, token, "app.example.net"); err == nil {
		t.Error("the handoff still works")
	}
	if uiQRStatus(t, uiQRPoll(u, begun.token, begun.binding))["status"] == "approved" {
		t.Error("the approved QR sign-in still works")
	}
}

func TestHandoffSessionDoesNotOpenThePanel(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "")
	rec := newRecorder()
	if _, err := u.sessions.CreateForHost(rec, newGetRequest("/"), auth.SessionData{UserID: id}, "app.example.net", auth.Parent{Started: time.Now()}); err != nil {
		t.Fatal(err)
	}
	session := sessionCookie(t, rec)
	if loc := location(u.get("/", session)); loc != "/login" {
		t.Errorf("home went to %q", loc)
	}
	if rec := u.get("/login?redirect_uri=/", session); rec.Code != http.StatusOK {
		t.Errorf("login went to %q", location(rec))
	}
}

func TestSignOutNeedsTheFormToken(t *testing.T) {
	u := newUIHarness(t)
	session := u.signIn(t, u.addUser(t, "a@example.com", ""))
	req := newPostRequest("/logout", nil)
	req.AddCookie(session)
	rec := newRecorder()
	u.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || u.get("/", session).Code != http.StatusOK {
		t.Fatal("a forged sign-out worked")
	}
	u.postForm("/logout", nil, session)
	if u.get("/", session).Code == http.StatusOK {
		t.Fatal("the real sign-out did not work")
	}
}

func TestUsedCodesDoNotCount(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "")
	u.users.SetPasswordless(context.Background(), id, true)
	for i := range loginMaxFails + 3 {
		session := sessionCookie(t, u.postForm("/login", url.Values{"email": {"a@example.com"}}))
		u.db.Exec(`DELETE FROM otps`)
		code, _ := u.otps.Issue(context.Background(), id, auth.OTPAlone)
		u.postForm("/login/otp", url.Values{"code": {code}}, session)
		if u.get("/", session).Code != http.StatusOK {
			t.Fatalf("sign-in %d failed", i)
		}
	}
}

func TestEmailCodeAsksForTheAuthenticator(t *testing.T) {
	ctx := context.Background()
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "")
	u.users.SetPasswordless(ctx, id, true)
	signIn := func(remember string, cookies ...*http.Cookie) (*http.Cookie, string) {
		session := sessionCookie(t, u.postForm("/login", url.Values{"email": {"a@example.com"}}))
		u.db.Exec(`DELETE FROM otps`)
		code, _ := u.otps.Issue(ctx, id, auth.OTPAlone)
		rec := u.postForm("/login/otp", url.Values{"code": {code}, "remember_device": {remember}}, append(cookies, session)...)
		return session, location(rec)
	}
	session, next := signIn("")
	if next == "/login/totp" || u.get("/", session).Code != http.StatusOK {
		t.Fatalf("without an authenticator the code went to %q", next)
	}

	key, _ := auth.GenerateSecret("GateKeeper", "a@example.com")
	now := time.Now()
	code, _ := totp.GenerateCode(key.Secret(), now)
	if _, err := u.h.totp.ConfirmEnrollment(ctx, id, key.Secret(), code); err != nil {
		t.Fatal(err)
	}
	session, next = signIn("1")
	if next != "/login/totp" {
		t.Fatalf("the code alone went to %q", next)
	}
	for _, path := range []string{"/", "/security", "/register/passkey"} {
		if loc := location(u.get(path, session)); loc != "/login/totp" {
			t.Errorf("%s went to %q", path, loc)
		}
	}
	var trusted int
	u.db.QueryRow(`SELECT COUNT(*) FROM trusted_devices`).Scan(&trusted)
	if trusted != 0 {
		t.Error("the device was remembered before the authenticator")
	}
	if loc := location(u.postForm("/login/otp", url.Values{"code": {"000000"}}, session)); loc != "/login" {
		t.Errorf("going back to the code went to %q", loc)
	}
	rec := u.postForm("/login/totp", url.Values{"code": {code}, "remember_device": {"1"}}, session)
	if u.get("/", session).Code != http.StatusOK {
		t.Fatal("the authenticator did not finish the sign-in")
	}
	if detail := lmAuditDetail(t, u, "login.success"); detail != "passwordless" {
		t.Errorf("logged as %q", detail)
	}
	var remembered *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name != "gk_session" && c.Value != "" && strings.Contains(c.Name, "trust") {
			remembered = c
		}
	}
	if remembered == nil {
		t.Fatal("the device was not remembered")
	}
	if session, _ = signIn("", remembered); u.get("/", session).Code != http.StatusOK {
		t.Error("a remembered device was asked again")
	}
}

func TestEnrollingDuringAPasswordSignInCounts(t *testing.T) {
	ctx := context.Background()
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	session := sessionCookie(t, u.postForm("/login", url.Values{"email": {"a@example.com"}, "password": {"correct-horse-battery"}}))
	u.db.Exec(`DELETE FROM otps`)
	code, _ := u.otps.Issue(ctx, id, auth.OTPAfterPassword)
	key, _ := auth.GenerateSecret("GateKeeper", "a@example.com")
	now, _ := totp.GenerateCode(key.Secret(), time.Now())
	if _, err := u.h.totp.ConfirmEnrollment(ctx, id, key.Secret(), now); err != nil {
		t.Fatal(err)
	}
	if loc := location(u.postForm("/login/otp", url.Values{"code": {code}}, session)); loc != "/login/totp" {
		t.Errorf("the code alone went to %q", loc)
	}
}

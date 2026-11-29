package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func socialUser(t *testing.T) (*uiHarness, string, func() string) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = fakeSocialProvider{}
	t.Cleanup(func() { http.DefaultTransport = old })
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	u.h.socialAccounts.Create(context.Background(), id, "google", "attacker", "a@example.com")
	u.set(t, "social_google_enabled", "1")
	u.set(t, "social_google_client_id", "c")
	u.set(t, "social_google_client_secret", "s")
	return u, id, func() string {
		return location(u.get("/auth/social/google/callback?state=s&code=c", &http.Cookie{Name: "__Host-gk_oauth_state", Value: "s"}))
	}
}

func TestSocialSignInAsksForTheAuthenticator(t *testing.T) {
	u, id, _ := socialUser(t)
	secret := uiAcctEnrollTOTP(t, u, id)
	rec := u.get("/auth/social/google/callback?state=s&code=c", &http.Cookie{Name: "__Host-gk_oauth_state", Value: "s"})
	if location(rec) != "/login/totp" {
		t.Fatalf("social sign-in went to %q, want /login/totp", location(rec))
	}
	cookie := sessionCookie(t, rec)
	if loc := location(u.get("/", cookie)); loc != "/login/totp" {
		t.Fatalf("home before the code went to %q", loc)
	}
	if u.auditCount("login.social") != 0 {
		t.Fatal("sign-in logged before the code")
	}
	u.postForm("/login/totp", url.Values{"code": {uiAcctTOTPCode(t, secret)}}, cookie)
	if u.get("/", cookie).Code != http.StatusOK || u.auditCount("login.social") != 1 || u.auditCount("login.success") != 0 {
		t.Fatal("the code did not finish the social sign-in")
	}
}

func TestAllowedDomainsApplyToEverySignIn(t *testing.T) {
	u, id, social := socialUser(t)
	if loc := social(); loc != "/" {
		t.Fatalf("social sign-in without a domain list went to %q", loc)
	}
	u.set(t, "allowed_email_domains", "other.com")
	if loc := social(); loc != "/login?social_err=domain_not_allowed" {
		t.Errorf("social sign-in went to %q", loc)
	}
	if loc := lcQRLogin(t, u, id, "", nil); loc != "/login?social_err=domain_not_allowed" {
		t.Errorf("QR sign-in went to %q", loc)
	}
}

func TestSocialRegistrationHonoursTheDomainList(t *testing.T) {
	u, id, social := socialUser(t)
	u.db.Exec(`DELETE FROM social_accounts WHERE user_id=?`, id)
	u.set(t, "registration_mode", "open")
	u.set(t, "registration_allowed_domains", "example.com")
	if loc := social(); loc != "/login?social_err=domain_not_allowed" {
		t.Fatalf("registration from evil.com went to %q", loc)
	}
	if user, _ := u.users.GetByEmail(context.Background(), "attacker@evil.com"); user != nil {
		t.Fatal("an account was created")
	}
}

func TestNewRecoveryCodesNeedACode(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	secret := uiAcctEnrollTOTP(t, u, id)
	cookie := u.signIn(t, id)
	before := func() (hash string) {
		u.db.QueryRow(`SELECT group_concat(code_hash) FROM totp_recovery_codes WHERE user_id=?`, id).Scan(&hash)
		return hash
	}
	old := before()
	body := u.postForm("/profile/totp/recovery-codes", url.Values{"code": {"abcdef"}}, cookie).Body.String()
	if before() != old || !strings.Contains(body, `name="csrf_token" value="test-csrf-token"`) {
		t.Fatal("a wrong code changed the recovery codes or broke the form")
	}
	body = u.postForm("/profile/totp/recovery-codes", url.Values{"code": {uiAcctTOTPCode(t, secret)}}, cookie).Body.String()
	if before() == old || !strings.Contains(body, "They are not shown again") || u.auditCount("totp.recovery_renewed") != 1 {
		t.Fatal("new codes were not created")
	}
	if n, _ := u.h.totp.RecoveryCodeCount(context.Background(), id); n != 8 {
		t.Fatalf("%d codes, want 8", n)
	}
}

func TestFailedCodeEmailIsShown(t *testing.T) {
	u := newUIHarness(t)
	u.addUser(t, "a@example.com", "correct-horse-battery")
	form := url.Values{"email": {"a@example.com"}, "password": {"correct-horse-battery"}}
	good := *u.smtpPort
	*u.smtpPort = 1
	for range 5 {
		rec := u.postForm("/login", form)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "could not be emailed") {
			t.Fatalf("failed email = %d", rec.Code)
		}
	}
	if u.auditCount("otp.send_failed") != 5 || u.auditCount("otp.sent") != 0 {
		t.Error("wrong audit rows")
	}
	*u.smtpPort = good
	for range 3 {
		if rec := u.postForm("/login", form); location(rec) != "/login/otp" {
			t.Fatalf("failed emails used up the code limit: %d", rec.Code)
		}
	}
	if rec := u.postForm("/login", form); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Try again in 10 minutes") {
		t.Fatalf("code limit = %d", rec.Code)
	}
}

func TestSessionEndsAtItsLongestAge(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	limit := 24 * time.Hour
	u.sessions.SetMaxAge(func() time.Duration { return limit })
	cookie := u.signIn(t, id)
	age := func(d time.Duration) { u.db.Exec(`UPDATE sessions SET created_at=?`, time.Now().Add(-d).Unix()) }

	age(23*time.Hour + 50*time.Minute)
	if u.get("/", cookie).Code != http.StatusOK {
		t.Fatal("ended early")
	}
	var left int64
	u.db.QueryRow(`SELECT expires_at-? FROM sessions`, time.Now().Unix()).Scan(&left)
	if left > 601 {
		t.Errorf("renewed past the limit, %d seconds left", left)
	}
	age(25 * time.Hour)
	limit = 0
	u.db.Exec(`UPDATE sessions SET expires_at=?`, time.Now().Add(time.Hour).Unix())
	if u.get("/", cookie).Code != http.StatusOK {
		t.Error("zero should mean no limit")
	}
	limit = 24 * time.Hour
	if loc := location(u.get("/", cookie)); loc != "/login" {
		t.Errorf("an old session went to %q", loc)
	}
}

func TestSessionCookieLastsUntilTheLongestAge(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	u.sessions.SetMaxAge(func() time.Duration { return 30 * 24 * time.Hour })
	if left := time.Until(u.signIn(t, id).Expires); left < 29*24*time.Hour || left > 30*24*time.Hour {
		t.Errorf("cookie ends in %v", left)
	}
	u.sessions.SetMaxAge(func() time.Duration { return 0 })
	if left := time.Until(u.signIn(t, id).Expires); left < 399*24*time.Hour {
		t.Errorf("cookie without a limit ends in %v", left)
	}
}

func TestIdleSessionStillEnds(t *testing.T) {
	u := newUIHarness(t)
	cookie := u.signIn(t, u.addUser(t, "a@example.com", "correct-horse-battery"))
	u.db.Exec(`UPDATE sessions SET expires_at=1`)
	if loc := location(u.get("/", cookie)); loc != "/login" {
		t.Errorf("an idle session went to %q", loc)
	}
}

package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

func TestPanelPagesNeedASession(t *testing.T) {
	u := newUIHarness(t)
	for _, path := range []string{"/", "/security", "/devices"} {
		if rec := u.get(path); rec.Code != http.StatusFound || location(rec) != "/login" {
			t.Errorf("%s: %d %q", path, rec.Code, location(rec))
		}
	}
}

func TestPanelPagesRender(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "sarah@example.com", "correct-horse-battery")
	other := u.addUser(t, "other@example.com", "correct-horse-battery")
	u.users.SetDisplayName(context.Background(), id, "Sarah Chen")
	for _, k := range []string{"enabled", "client_id", "client_secret"} {
		u.set(t, "social_google_"+k, "1")
	}
	u.h.socialAccounts.Create(context.Background(), id, "google", "g-1", "sarah@gmail.example")
	u.signIn(t, id)
	theirs := u.signIn(t, other)
	cookie := u.signIn(t, id)
	for path, wants := range map[string][]string{
		"/":         {"Hi Sarah.", "You have no apps yet.", ">sarah@example.com</div>"},
		"/security": {"Barely locked.", "Three sides open.", "Add a passkey"},
		"/devices":  {"2 devices.", "sarah@gmail.example", "Disconnect", "Sign out the others"},
	} {
		rec := u.get(path, cookie)
		body := rec.Body.String()
		for _, want := range append(wants, "</html>", "Sign out") {
			if !strings.Contains(body, want) {
				t.Errorf("%s (%d): no %q", path, rec.Code, want)
			}
		}
		if strings.Contains(body, theirs.Value) || strings.Contains(body, "other@example.com") {
			t.Errorf("%s shows another person", path)
		}
	}
	u.db.Exec(`UPDATE users SET password_hash='' WHERE id=?`, id)
	if body := u.get("/devices", cookie).Body.String(); strings.Contains(body, "Disconnect") || !strings.Contains(body, "Your only way in") {
		t.Error("the only way to sign in can be disconnected")
	}
}

func TestSecurityRing(t *testing.T) {
	u := newUIHarness(t)
	ctx := context.Background()
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	check := func(lit int, open, next string) {
		t.Helper()
		user, _ := u.users.GetByID(ctx, id)
		v := u.h.security(ctx, user)
		n := 0
		for _, d := range v.Dashes {
			if d.On {
				n++
			}
		}
		if len(v.Dashes) != 24 || n != lit || v.Open != open || v.NextURL != next {
			t.Errorf("%d of %d lit, %q, next %q, want %d, %q, %q", n, len(v.Dashes), v.Open, v.NextURL, lit, open, next)
		}
	}
	check(6, "Three sides open.", "/register/passkey")
	u.db.Exec(`INSERT INTO passkeys (id,user_id,name,credential_id,credential_data,created_at) VALUES ('p',?,'k','ab','{}',1)`, id)
	check(12, "Two sides open.", "/profile/totp/enroll")
	cookie := u.signIn(t, id)
	secret := "JBSWY3DPEHPK3PXP"
	u.postForm("/profile/totp/enroll", url.Values{"secret": {secret}, "code": {uiAcctTOTPCode(t, secret)}}, cookie)
	check(24, "Every side closed.", "")
	u.db.Exec(`DELETE FROM totp_recovery_codes WHERE rowid IN (SELECT rowid FROM totp_recovery_codes WHERE user_id=? LIMIT 4)`, id)
	check(21, "One side open.", "/profile/totp/recovery-codes")
}

func TestFirstName(t *testing.T) {
	for want, user := range map[string]queries.User{
		"Sarah": {DisplayName: " Sarah Chen", Email: "x@example.com"},
		"diego": {Email: "diego@example.com"},
	} {
		if got := firstName(&user); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestHomeShowsTheUsername(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "sarah@example.com", "correct-horse-battery")
	u.users.SetUsername(context.Background(), id, "sarah")
	if body := u.get("/", u.signIn(t, id)).Body.String(); !strings.Contains(body, ">sarah | sarah@example.com</div>") {
		t.Error("Home does not show the username next to the email")
	}
}

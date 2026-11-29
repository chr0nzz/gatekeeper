package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"
)

func (a *adminHarness) audits(event string) (n int, actor string) {
	a.db.QueryRow(`SELECT COUNT(*), COALESCE(MAX(actor_id),'') FROM audit_log WHERE event=?`, event).Scan(&n, &actor)
	return n, actor
}

func TestAdminCanResetAnotherAdmins2FA(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	enrollAdminTOTP(t, a, cookie)
	self := a.adminID
	hash, _ := auth.HashPassword(adminTestPassword)
	a.admins.Create(ctx, "two@example.com", hash, "")
	two, _ := a.admins.GetByEmail(ctx, "two@example.com")
	sess, _ := a.sessions.Create(ctx, two.ID)
	other := &http.Cookie{Name: adminCookieName, Value: sess}

	a.postForm("/admins/"+self+"/reset-2fa", nil, cookie)
	if on, _ := a.h.totp.Enabled(ctx, "admin:"+self); !on {
		t.Fatal("an admin skipped the code by resetting themselves")
	}
	if body := a.get("/admins", other).Body.String(); !strings.Contains(body, "/admins/"+self+"/reset-2fa") {
		t.Fatal("no reset button")
	}
	a.postForm("/admins/"+self+"/reset-2fa", nil, other)
	if on, _ := a.h.totp.Enabled(ctx, "admin:"+self); on {
		t.Fatal("2FA is still on")
	}
}

func TestAdminNewRecoveryCodes(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	_, codes := enrollAdminTOTP(t, a, cookie)
	if body := a.postForm("/profile/totp/recovery-codes", url.Values{"code": {"abcdef"}}, cookie).Body.String(); strings.Contains(body, "Save these recovery codes") {
		t.Fatal("a wrong code made new codes")
	}
	body := a.postForm("/profile/totp/recovery-codes", url.Values{"code": {codes[0]}}, cookie).Body.String()
	if !strings.Contains(body, "Save these recovery codes") {
		t.Fatal("no new codes")
	}
	pending := adminPasswordLogin(t, a)
	if rec := a.postForm("/login/totp", url.Values{"code": {codes[1]}}, pending); hasAdminSession(rec.Result()) {
		t.Fatal("an old recovery code still works")
	}
}

func TestRemovingSomeoneFromARuleEndsTheirTokens(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	stay, gone := a.addUser(t, "stay@example.com"), a.addUser(t, "gone@example.com")
	a.policies(t, "family", stay, gone)
	pol, _ := a.h.policies.GetByName(ctx, "family")
	a.db.Exec(`INSERT INTO oidc_clients (id, client_id, client_secret, redirect_uris, name, created_at, policy_id) VALUES ('c','app','x','[]','App',0,?),('d','open','x','[]','Open',0,'')`, pol.ID)
	future := time.Now().Add(time.Hour).Unix()
	for i, row := range [][2]string{{stay, "app"}, {gone, "app"}, {gone, "open"}} {
		id := string(rune('a' + i))
		a.db.Exec(`INSERT INTO oidc_tokens (id, auth_request_id, client_id, user_id, access_token, refresh_token, scopes, created_at, access_expires, refresh_expires) VALUES (?,'r',?,?,?,?,'[]',1,?,?)`,
			id, row[1], row[0], "at"+id, auth.HashToken("rt"+id), future, future)
	}
	a.db.Exec(`INSERT INTO oidc_tokens (id, auth_request_id, client_id, user_id, access_token, scopes, created_at, access_expires) VALUES ('m','r','app',NULL,'atm','[]',1,?)`, future)

	a.db.Exec(`DELETE FROM policy_members WHERE user_id=?`, gone)
	if _, err := a.h.oidcStorage.TokenRequestByRefreshToken(ctx, "rtb"); err == nil {
		t.Error("a refresh token worked for someone outside the rule")
	}
	if _, err := a.h.oidcStorage.TokenRequestByRefreshToken(ctx, "rta"); err != nil {
		t.Errorf("a member could not refresh: %v", err)
	}
	a.postForm("/policies/"+pol.ID+"/members/"+gone+"/remove", nil, cookie)
	var left string
	a.db.QueryRow(`SELECT group_concat(id) FROM (SELECT id FROM oidc_tokens ORDER BY id)`).Scan(&left)
	if left != "a,c,m" {
		t.Errorf("tokens left = %q, want a,c,m", left)
	}
	if n, actor := a.audits("policy.member_removed"); n != 1 || actor != a.adminID {
		t.Errorf("audit = %d by %q", n, actor)
	}
}

func (a *adminHarness) policies(t *testing.T, name string, members ...string) {
	t.Helper()
	ctx := context.Background()
	if err := a.h.policies.Create(ctx, name, ""); err != nil {
		t.Fatal(err)
	}
	pol, _ := a.h.policies.GetByName(ctx, name)
	for _, m := range members {
		a.h.policies.AddMember(ctx, pol.ID, m)
	}
}

func TestRuleInUseCannotBeDeleted(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.policies(t, "family", a.addUser(t, "u@example.com"))
	pol, _ := a.h.policies.GetByName(context.Background(), "family")
	a.db.Exec(`INSERT INTO oidc_clients (id, client_id, client_secret, redirect_uris, name, created_at, policy_id) VALUES ('c','app','x','[]','App',0,?)`, pol.ID)

	rec := a.postForm("/policies/"+pol.ID+"/delete", nil, cookie)
	if !strings.Contains(a.get(adminLocation(rec), cookie).Body.String(), "An app still uses this rule") {
		t.Error("no explanation")
	}
	if again, _ := a.h.policies.GetByName(context.Background(), "family"); again == nil {
		t.Fatal("a rule in use was deleted")
	}
	a.db.Exec(`DELETE FROM oidc_clients`)
	a.postForm("/policies/"+pol.ID+"/delete", nil, cookie)
	var members int
	a.db.QueryRow(`SELECT COUNT(*) FROM policy_members`).Scan(&members)
	if members != 0 {
		t.Error("members were left behind")
	}
}

func TestAdminChangesAreLogged(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	id := a.addUser(t, "u@example.com")
	for event, req := range map[string]struct {
		path string
		form url.Values
	}{
		"user.passwordless_changed": {"/users/" + id + "/passwordless", url.Values{"enabled": {"1"}}},
		"client.created":            {"/clients", url.Values{"client_id": {"app"}, "name": {"App"}, "redirect_uris": {"https://a.example.com/cb"}}},
		"settings.updated":          {"/settings/sessions", url.Values{"session_max_days": {"14"}}},
		"policy.created":            {"/policies", url.Values{"name": {"p"}}},
		"group.created":             {"/groups", url.Values{"name": {"g"}}},
		"social.settings_updated":   {"/social", nil},
		"backup.settings_updated":   {"/backups/settings", nil},
		"admin.profile_updated":     {"/profile/display-name", url.Values{"display_name": {"x"}}},
	} {
		a.postForm(req.path, req.form, cookie)
		if n, actor := a.audits(event); n != 1 || actor != a.adminID {
			t.Errorf("%s: %d rows by %q", event, n, actor)
		}
	}
	if got := a.settings.Get(context.Background(), "session_max_days", ""); got != "14" {
		t.Errorf("session_max_days = %q", got)
	}
}

func TestPasskeyCountsAsSecondFactor(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	id := a.addUser(t, "u@example.com")
	if body := a.get("/users", cookie).Body.String(); !strings.Contains(body, "No 2FA") {
		t.Skip("users page has no 2FA filter")
	}
	count := func() (n int) {
		a.db.QueryRow(`SELECT COUNT(*) FROM users WHERE disabled=0 AND totp_enabled=0 AND id NOT IN (SELECT user_id FROM passkeys)`).Scan(&n)
		return n
	}
	before := a.get("/", cookie).Body.String()
	a.db.Exec(`INSERT INTO passkeys (id,user_id,name,credential_id,credential_data,created_at) VALUES ('p',?,'k','ab','{}',1)`, id)
	if after := a.get("/", cookie).Body.String(); count() != 0 || before == after || strings.Contains(after, "user has no 2FA") {
		t.Error("a passkey user still counts as having no 2FA")
	}
}

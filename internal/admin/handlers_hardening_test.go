package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestAdminSignInFormsNeedTheToken(t *testing.T) {
	a := newAdminHarness(t)
	if rec := a.postWithoutCSRF("/setup"); rec.Code != http.StatusForbidden {
		t.Errorf("setup = %d", rec.Code)
	}
	cookie := a.signIn(t)
	for _, path := range []string{"/login", "/logout"} {
		if rec := a.postWithoutCSRF(path, cookie); rec.Code != http.StatusForbidden {
			t.Errorf("%s = %d", path, rec.Code)
		}
	}
	if rec := a.get("/", cookie); rec.Code != http.StatusOK {
		t.Error("the admin was signed out")
	}
	if !strings.Contains(a.get("/login").Body.String(), `name="csrf_token"`) {
		t.Error("the sign-in form has no token")
	}
}

func TestUserRoutesRefuseAdmins(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.db.Exec(`UPDATE admin_users SET totp_enabled=1, totp_secret='x'`)
	for _, action := range []string{"revoke-totp", "unlock", "disable", "password", "forget-devices"} {
		if rec := a.postForm("/people/admin:"+a.adminID+"/"+action, nil, cookie); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d", action, rec.Code)
		}
	}
	var on int
	a.db.QueryRow(`SELECT totp_enabled FROM admin_users`).Scan(&on)
	if on != 1 {
		t.Error("the admin authenticator was removed")
	}
	id := a.addUser(t, "u@example.com")
	if rec := a.postForm("/people/"+id+"/unlock", nil, cookie); rec.Code != http.StatusSeeOther {
		t.Errorf("unlock of a real user = %d", rec.Code)
	}
}

func TestExportKeepsFormulasAsText(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.db.Exec(`INSERT INTO audit_log (id, event, detail, created_at) VALUES ('x','login.failure','=HYPERLINK("https://evil.test","a, b")', strftime('%s','now'))`)
	body := a.get("/log/export.csv", cookie).Body.String()
	if !strings.Contains(body, `"'=HYPERLINK(""https://evil.test"",""a, b"")"`) {
		t.Errorf("export:\n%s", body)
	}
}

func TestSignupSettingsAreChecked(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.postForm("/system/signup", url.Values{"registration_mode": {"approval"}, "registration_allowed_domains": {"example.com"}}, cookie)
	a.postForm("/system/signup", url.Values{"registration_mode": {"anything"}}, cookie)
	a.postForm("/system/signup", url.Values{"registration_mode": {"open"}, "registration_allowed_domains": {"@"}}, cookie)
	ctx := context.Background()
	if got := a.settings.Get(ctx, "registration_mode", ""); got != "approval" {
		t.Errorf("mode = %q", got)
	}
	if got := a.settings.Get(ctx, "registration_allowed_domains", ""); got != "example.com" {
		t.Errorf("domains = %q", got)
	}
}

func TestBackupFromAnotherStorageIsNotFetched(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.set(t, "backup_storage", "local")
	a.set(t, "backup_local_path", t.TempDir())
	a.db.Exec(`INSERT INTO backups (id, name, size, storage, created_at) VALUES ('b','x.db.enc',1,'s3',1)`)
	if rec := a.get("/backups/b/download", cookie); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "no longer configured") {
		t.Errorf("download = %d %s", rec.Code, rec.Body)
	}
}

func TestVersionIsAPage(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	rec := a.get("/version", cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-check="/api/version-check"`) || strings.Contains(rec.Body.String(), "update-modal") {
		t.Fatalf("version page = %d", rec.Code)
	}
	if !strings.Contains(a.get("/system", cookie).Body.String(), `href="/version"`) {
		t.Error("the Version tile does not open the page")
	}
	if a.get("/version").Code == http.StatusOK {
		t.Error("the page opens without signing in")
	}
}

func TestSetupSignsTheFirstAdminIn(t *testing.T) {
	a := newAdminHarness(t)
	form := url.Values{"email": {"First@Example.com"}, "password": {"correct-horse-battery"}, "confirm": {"different-horse"}}
	session := func() *http.Cookie {
		rec := a.postForm("/setup", form)
		for _, c := range rec.Result().Cookies() {
			if c.Name == adminCookieName && c.Value != "" {
				return c
			}
		}
		return nil
	}
	if session() != nil {
		t.Fatal("a failed setup signed someone in")
	}
	form.Set("confirm", "correct-horse-battery")
	cookie := session()
	if cookie == nil {
		t.Fatal("setup did not sign in")
	}
	if a.get("/", cookie).Code != http.StatusOK {
		t.Error("the first page does not open")
	}
	if session() != nil {
		t.Error("setup worked a second time")
	}
	var admins int
	a.db.QueryRow(`SELECT COUNT(*) FROM admin_users`).Scan(&admins)
	if admins != 1 {
		t.Errorf("%d admins", admins)
	}
}

func TestFirstTodayPage(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	body := a.get("/", cookie).Body.String()
	for _, want := range []string{"Welcome.", "Four steps", `href="/account/passkey"`, `href="/system/email"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the first page is missing %q", want)
		}
	}
	a.db.Exec(`UPDATE admin_users SET totp_enabled=1`)
	if strings.Contains(a.get("/", cookie).Body.String(), `href="/account/passkey"`) {
		t.Error("an authenticator does not finish the step")
	}
}

func TestAdminPagesUseTheAdminIcon(t *testing.T) {
	a := newAdminHarness(t)
	pages := map[string]string{"/setup": a.get("/setup").Body.String()}
	cookie := a.signIn(t)
	pages["/login"] = a.get("/login").Body.String()
	pages["/"] = a.get("/", cookie).Body.String()
	for path, body := range pages {
		if strings.Contains(body, `"/static/favicon.svg"`) || !strings.Contains(body, "/static/favicon-admin.svg") || !strings.Contains(body, "icon-admin-180.png") || strings.Count(body, `rel="icon"`) != 1 {
			t.Errorf("%s does not use the admin icon", path)
		}
	}
}

func TestOldPagesMove(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	for old, want := range map[string]string{
		"/users": "/people", "/users/": "/people/", "/users/x/name?a=b&c=d": "/people/x/name?a=b&c=d", "/policies/new": "/rules/new",
		"/audit?days=7": "/log?days=7", "/audit/export.csv": "/log/export.csv", "/settings/email": "/system/email", "/webhooks": "/notifications",
		"/integrations/traefik": "/guides/traefik", "/profile/passkey": "/account/passkey", "/clients/a%2Fb/test": "/apps/oidc/a%2Fb/test",
		"/users//evil.com": "/people/evil.com", "/users/%0d%0aX:y": "/people/%0d%0aX:y",
	} {
		rec := a.get(old, cookie)
		if rec.Code != http.StatusTemporaryRedirect || adminLocation(rec) != want {
			t.Errorf("%s went to %d %q, want %q", old, rec.Code, adminLocation(rec), want)
		}
	}
	for _, page := range []string{"/people", "/rules", "/log", "/system", "/notifications", "/guides", "/account"} {
		if rec := a.get(page, cookie); rec.Code != http.StatusOK {
			t.Errorf("%s = %d", page, rec.Code)
		}
		if rec := a.get(page); rec.Code == http.StatusOK {
			t.Errorf("%s opens without signing in", page)
		}
	}
	if rec := a.postForm("/policies", url.Values{"name": {"x"}}, cookie); rec.Code != http.StatusTemporaryRedirect || adminLocation(rec) != "/rules" {
		t.Errorf("a posted form went to %d %q", rec.Code, adminLocation(rec))
	}
	if rec := a.get("/userspace", cookie); rec.Code != http.StatusNotFound {
		t.Errorf("/userspace = %d", rec.Code)
	}
}

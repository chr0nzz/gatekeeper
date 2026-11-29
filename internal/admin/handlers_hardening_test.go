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
		if rec := a.postForm("/users/admin:"+a.adminID+"/"+action, nil, cookie); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d", action, rec.Code)
		}
	}
	var on int
	a.db.QueryRow(`SELECT totp_enabled FROM admin_users`).Scan(&on)
	if on != 1 {
		t.Error("the admin authenticator was removed")
	}
	id := a.addUser(t, "u@example.com")
	if rec := a.postForm("/users/"+id+"/unlock", nil, cookie); rec.Code != http.StatusSeeOther {
		t.Errorf("unlock of a real user = %d", rec.Code)
	}
}

func TestExportKeepsFormulasAsText(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.db.Exec(`INSERT INTO audit_log (id, event, detail, created_at) VALUES ('x','login.failure','=HYPERLINK("https://evil.test","a, b")', strftime('%s','now'))`)
	body := a.get("/audit/export.csv", cookie).Body.String()
	if !strings.Contains(body, `"'=HYPERLINK(""https://evil.test"",""a, b"")"`) {
		t.Errorf("export:\n%s", body)
	}
}

func TestSignupSettingsAreChecked(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.postForm("/settings/signup", url.Values{"registration_mode": {"approval"}, "registration_allowed_domains": {"example.com"}}, cookie)
	a.postForm("/settings/signup", url.Values{"registration_mode": {"anything"}}, cookie)
	a.postForm("/settings/signup", url.Values{"registration_mode": {"open"}, "registration_allowed_domains": {"@"}}, cookie)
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
	if !strings.Contains(a.get("/settings", cookie).Body.String(), `href="/version"`) {
		t.Error("the Version tile does not open the page")
	}
	if a.get("/version").Code == http.StatusOK {
		t.Error("the page opens without signing in")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"1.0.0-1", "1.0.0", 1}, {"1.0.0", "1.0.0-1", -1}, {"1.0.0-2", "1.0.0-1", 1}, {"1.0.0-1", "1.0.0-1", 0},
		{"1.0.1", "1.0.0-1", 1}, {"1.0.0", "0.9.13", 1}, {"0.9.13", "0.9.9", 1}, {"1.0.0", "1.0.0", 0},
	} {
		if got := compareVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

package admin

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/chr0nzz/gatekeeper/internal/auth"
)

func TestDeletedAdminLosesAccess(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword(adminTestPassword)
	a.admins.Create(ctx, "two@example.com", hash, "")
	two, _ := a.admins.GetByEmail(ctx, "two@example.com")
	sess, _ := a.sessions.Create(ctx, two.ID)
	a.db.Exec(`INSERT INTO passkeys (id,user_id,name,credential_id,credential_data,created_at) VALUES ('pk',?,'k','ab','{}',1)`, "admin:"+two.ID)

	if rec := a.postForm("/admins/"+two.ID+"/delete", nil, cookie); adminLocation(rec) != "/admins" {
		t.Fatalf("delete went to %q", adminLocation(rec))
	}
	if rec := a.get("/people", &http.Cookie{Name: adminCookieName, Value: sess}); adminLocation(rec) != "/login" {
		t.Error("a deleted admin is still signed in")
	}
	if _, _, _, err := a.h.passkeys.FindCredentialByID(ctx, []byte{0xab}); err == nil {
		t.Error("a deleted admin's passkey is still registered")
	}
	orphan, _ := a.sessions.Create(ctx, two.ID)
	if rec := a.get("/people", &http.Cookie{Name: adminCookieName, Value: orphan}); adminLocation(rec) != "/login" {
		t.Error("a session without an admin works")
	}
}

func TestAdminPasswordChangeEndsOtherSessions(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	other, _ := a.sessions.Create(context.Background(), a.adminID)
	a.postForm("/account/password", url.Values{"current_password": {adminTestPassword}, "new_password": {"another-long-password"}, "confirm_password": {"another-long-password"}}, cookie)
	if rec := a.get("/people", &http.Cookie{Name: adminCookieName, Value: other}); adminLocation(rec) != "/login" {
		t.Error("another session survived")
	}
	if a.get("/people", cookie).Code != http.StatusOK {
		t.Error("the current session was ended")
	}
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE event='password.changed'`).Scan(&n)
	if n != 1 {
		t.Errorf("audit rows = %d, want 1", n)
	}
}

func TestAdminSmallFixes(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	if rec := a.postForm("/login", url.Values{"email": {"Admin@Example.com"}, "password": {adminTestPassword}}); !hasAdminSession(rec.Result()) {
		t.Error("mixed-case admin email did not sign in")
	}
	if !strings.Contains(a.get("/account/passkey", cookie).Body.String(), a.adminID) {
		t.Error("passkey page has no profile")
	}
	id := a.addUser(t, "u@example.com")
	for path, form := range map[string]url.Values{
		"/people/" + id + "/password":   {"password": {"x"}},
		"/people/" + id + "/make-admin": {"password": {"x"}, "confirm": {"x"}},
		"/admins":                       {"email": {"z@example.com"}, "password": {"x"}, "confirm": {"x"}},
	} {
		rec := a.postForm(path, form, cookie)
		body := rec.Body.String()
		if path := adminLocation(rec); path != "" {
			body = a.get(path, cookie).Body.String()
		}
		if !strings.Contains(body, "alert-err") || !strings.Contains(body, "at least 12 characters") {
			t.Errorf("%s did not explain the weak password", path)
		}
	}
	a.postForm("/people", url.Values{"email": {"New@Example.com"}, "password": {"correct-horse-battery"}}, cookie)
	if u, _ := a.users.GetByEmail(context.Background(), "new@example.com"); u == nil || u.Email != "new@example.com" {
		t.Error("new user email was not lowercased")
	}
}

func encryptBackupForTest(t *testing.T, plain []byte) []byte {
	t.Helper()
	key := sha256.Sum256([]byte(adminTestSecret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plain, nil)
}

func TestRestoreRejectsANonDatabase(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	dir := t.TempDir()
	a.set(t, "backup_storage", "local")
	a.set(t, "backup_local_path", dir)
	if err := os.WriteFile(dir+"/bad.db.enc", encryptBackupForTest(t, []byte("not a database")), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO backups (id, name, size, storage, created_at) VALUES ('b','bad.db.enc',1,'local',1)`); err != nil {
		t.Fatal(err)
	}
	rec := a.postForm("/backups/b/restore", nil, cookie)
	if !strings.Contains(adminLocation(rec), "not+a+valid") {
		t.Errorf("restore went to %q", adminLocation(rec))
	}
	if _, err := os.Stat(a.h.dbPath + ".restore"); err == nil {
		t.Error("an invalid backup was staged")
	}
}

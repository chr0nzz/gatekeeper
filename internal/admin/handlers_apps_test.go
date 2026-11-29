package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAppsPageAndKeys(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	id := a.addUser(t, "u@example.com")
	one, _ := a.h.apps.Discover(ctx, "one.example.com")
	two, _ := a.h.apps.Discover(ctx, "two.example.com")
	a.policies(t, "shared")
	pol, _ := a.h.policies.GetByName(ctx, "shared")
	for _, key := range []string{one, two} {
		a.postForm("/apps/edit", url.Values{"key": {key}, "policy_id": {pol.ID}}, cookie)
	}
	body := a.get("/apps", cookie).Body.String()
	if !strings.Contains(body, `data-state="none"`) || !strings.Contains(body, "one.example.com") {
		t.Fatal("apps page is missing slots")
	}
	form := url.Values{"key": {one}, "user_id": {id}, "give": {"1"}}
	if rec := a.postForm("/apps/key", form, cookie); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"shared":["two"]`) {
		t.Fatalf("shared rule = %d %s", rec.Code, rec.Body.String())
	}
	if n, _ := a.audits("key.given"); n != 0 {
		t.Fatal("logged a key that was not given")
	}
	form.Set("mode", "own")
	if rec := a.postForm("/apps/key", form, cookie); rec.Code != http.StatusOK {
		t.Fatalf("own = %d", rec.Code)
	}
	if n, actor := a.audits("key.given"); n != 1 || actor != a.adminID {
		t.Errorf("audit = %d by %q", n, actor)
	}
	if rec := a.postForm("/apps/key", url.Values{"key": {"fa:nope"}, "user_id": {id}}, cookie); rec.Code != http.StatusNotFound {
		t.Errorf("unknown app = %d", rec.Code)
	}
	for _, path := range []string{"/apps/key", "/apps/edit", "/apps/delete", "/requests/x/approve", "/requests/x/decline", "/users/" + id + "/ask-passkey"} {
		if rec := a.postWithoutCSRF(path, cookie); rec.Code != http.StatusForbidden {
			t.Errorf("%s without CSRF = %d", path, rec.Code)
		}
		if rec := a.postForm(path, nil); adminLocation(rec) != "/login" && adminLocation(rec) != "/setup" {
			t.Errorf("%s without a session went to %q", path, adminLocation(rec))
		}
	}
	a.postForm("/apps/delete", url.Values{"key": {two}}, cookie)
	if _, err := a.h.apps.Get(ctx, two); err == nil {
		t.Error("the app is still there")
	}
}

func TestKeyRequestsApproveAndDecline(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	id := a.addUser(t, "u@example.com")
	key, _ := a.h.apps.Discover(ctx, "one.example.com")
	a.policies(t, "staff")
	pol, _ := a.h.policies.GetByName(ctx, "staff")
	a.h.apps.SetPolicy(ctx, key, pol.ID)
	a.signedInOnce(t)

	ask := func() string {
		a.h.apps.RequestKey(ctx, id, key)
		reqs, _ := a.h.apps.Requests(ctx)
		if len(reqs) != 1 {
			t.Fatalf("requests = %+v", reqs)
		}
		return reqs[0].ID
	}
	if body := a.get("/", cookie).Body.String(); strings.Contains(body, "wants a key") {
		t.Error("dashboard shows requests when there are none")
	}
	a.postForm("/requests/"+ask()+"/decline", nil, cookie)
	if ok, _ := a.h.policies.IsUserInPolicyByID(ctx, pol.ID, id); ok {
		t.Fatal("decline gave the key")
	}
	req := ask()
	if body := a.get("/", cookie).Body.String(); !strings.Contains(body, "wants a key to one") {
		t.Error("dashboard does not show the request")
	}
	a.postForm("/requests/"+req+"/approve", nil, cookie)
	if ok, _ := a.h.policies.IsUserInPolicyByID(ctx, pol.ID, id); !ok {
		t.Fatal("approve gave no key")
	}
	if reqs, _ := a.h.apps.Requests(ctx); len(reqs) != 0 {
		t.Error("the request is still open")
	}
}

func TestAlarmNeedsABurst(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	id := a.addUser(t, "victim@example.com")
	add := func(n int, ip string, age time.Duration) {
		for i := range n {
			a.db.Exec(`INSERT INTO audit_log (id, event, user_id, ip, created_at) VALUES (?,'login.failure',?,?,?)`,
				fmt.Sprintf("%s-%v-%d", ip, age, i), id, ip, time.Now().Add(-age).Unix())
		}
	}
	add(50, "203.0.113.9:0", time.Hour)
	add(9, "203.0.113.40:0", time.Minute)
	if a.h.activeAlarm(ctx) != nil {
		t.Fatal("alarm without a burst")
	}
	add(1, "203.0.113.40:1", 2*time.Minute)
	got := a.h.activeAlarm(ctx)
	if got == nil || got.Count != 10 || got.Address != "203.0.113.40" || len(got.Users) != 1 || got.Users[0].Tries != 10 {
		t.Fatalf("alarm = %+v", got)
	}
	if !strings.Contains(a.get("/", cookie).Body.String(), "10 refused") {
		t.Error("dashboard does not show the alarm")
	}
}

func TestBackupReminder(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.signedInOnce(t)
	shows := func(text string) bool { return strings.Contains(a.get("/", cookie).Body.String(), text) }
	if !shows("No backup yet") {
		t.Error("no reminder without a backup")
	}
	a.db.Exec(`INSERT INTO backups (id, name, size, storage, created_at) VALUES ('b','b',1,'local',?)`, time.Now().Add(-9*24*time.Hour).Unix())
	if !shows("Last backup was 9 days ago") {
		t.Error("no reminder for an old backup")
	}
	a.db.Exec(`UPDATE backups SET created_at=?`, time.Now().Unix())
	if shows("Last backup was") || shows("No backup yet") {
		t.Error("reminder for a fresh backup")
	}
}

func TestInviteFormStoresRules(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.policies(t, "family")
	pol, _ := a.h.policies.GetByName(context.Background(), "family")
	if !strings.Contains(a.get("/invites", cookie).Body.String(), `name="policy_ids"`) {
		t.Error("no rules on the invite form")
	}
	a.postForm("/invites", url.Values{"policy_ids": {pol.ID}}, cookie)
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM invite_policies WHERE policy_id=?`, pol.ID).Scan(&n)
	if n != 1 {
		t.Error("the invite has no rule")
	}
}

func TestPasskeyReminderReportsAFailedEmail(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	id := a.addUser(t, "u@example.com")
	rec := a.postForm("/users/"+id+"/ask-passkey", nil, cookie)
	if !strings.Contains(a.get(adminLocation(rec), cookie).Body.String(), "could not be sent") {
		t.Error("a failed email was not shown")
	}
}

func (a *adminHarness) signedInOnce(t *testing.T) {
	t.Helper()
	if _, err := a.db.Exec(`INSERT INTO audit_log (id, event, created_at) VALUES ('first','login.success',1)`); err != nil {
		t.Fatal(err)
	}
}

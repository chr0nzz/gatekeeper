package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

func TestAppLauncherAndAskingForAKey(t *testing.T) {
	u := newUIHarness(t)
	ctx := context.Background()
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	apps := queries.NewAppStore(u.db)
	open, _ := apps.Discover(ctx, "open.example.com")
	shut, _ := apps.Discover(ctx, "shut.example.com")
	secret, _ := apps.Discover(ctx, "secret.example.com")
	u.h.policies.Create(ctx, "staff", "")
	pol, _ := u.h.policies.GetByName(ctx, "staff")
	for _, key := range []string{shut, secret} {
		apps.SetPolicy(ctx, key, pol.ID)
	}
	apps.Update(ctx, secret, "secret", true)
	cookie := u.signIn(t, id)

	body := u.get("/", cookie).Body.String()
	if !strings.Contains(body, `href="https://open.example.com"`) || strings.Contains(body, `href="https://shut.example.com"`) || !strings.Contains(body, `href="/apps/ask"`) || strings.Contains(body, "secret") {
		t.Fatal("wrong apps on the home page")
	}
	if list := u.get("/apps/ask", cookie).Body.String(); !strings.Contains(list, ">Ask</button>") || strings.Contains(list, "secret") {
		t.Error("wrong apps to ask for")
	}
	if rec := u.get("/apps/ask?key="+url.QueryEscape(shut), cookie); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Ask for a key") {
		t.Errorf("ask page = %d", rec.Code)
	}
	for _, key := range []string{open, secret, "fa:nope"} {
		u.postForm("/apps/ask", url.Values{"key": {key}}, cookie)
		if rec := u.get("/apps/ask?key="+url.QueryEscape(key), cookie); location(rec) != "/" {
			t.Errorf("%s can be asked for", key)
		}
	}
	for range 2 {
		u.postForm("/apps/ask", url.Values{"key": {shut}}, cookie)
	}
	reqs, _ := apps.Requests(ctx)
	if len(reqs) != 1 || reqs[0].AppKey != shut || u.auditCount("key.requested") != 1 {
		t.Fatalf("requests = %+v, audit = %d", reqs, u.auditCount("key.requested"))
	}
	if !strings.Contains(u.get("/apps/ask", cookie).Body.String(), ">Asked</span>") {
		t.Error("the list does not show the request")
	}
	u.set(t, "key_requests_enabled", "0")
	if strings.Contains(u.get("/", cookie).Body.String(), "shut") {
		t.Error("closed apps are shown when asking is off")
	}
	if rec := u.get("/apps/ask", cookie); location(rec) != "/" {
		t.Error("the list opens when asking is off")
	}
}

func TestOIDCSignInRecordsLastAccess(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	lcQRLogin(t, u, id, "?oidc_request="+lcAuthRequest(t, u, ""), nil)
	var n int
	u.db.QueryRow(`SELECT COUNT(*) FROM app_access WHERE user_id=? AND app_key='oidc:eng-client'`, id).Scan(&n)
	if n != 1 {
		t.Error("no last access for the OIDC app")
	}
}

func TestInviteGivesKeys(t *testing.T) {
	u := newUIHarness(t)
	ctx := context.Background()
	u.h.policies.Create(ctx, "family", "")
	pol, _ := u.h.policies.GetByName(ctx, "family")
	token, _ := u.h.invites.Create(ctx, "", "", "admin", 7)
	u.h.invites.SetPolicies(ctx, token, []string{pol.ID})
	u.postForm("/register", url.Values{"invite_token": {token}, "email": {"new@example.com"}, "password": {"correct-horse-battery"}, "confirm_password": {"correct-horse-battery"}})
	user, _ := u.users.GetByEmail(ctx, "new@example.com")
	if user == nil {
		t.Fatal("no account")
	}
	if ok, _ := u.h.policies.IsUserInPolicyByID(ctx, pol.ID, user.ID); !ok {
		t.Error("the invite gave no key")
	}
}

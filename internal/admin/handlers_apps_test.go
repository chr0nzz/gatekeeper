package admin

import (
	"bytes"
	"context"
	"fmt"
	"github.com/chr0nzz/gatekeeper/internal/auth"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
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
	if body := a.get("/apps", cookie).Body.String(); !strings.Contains(body, "2 apps.") || !strings.Contains(body, "one has no keys.") {
		t.Fatal("apps page is missing its tiles")
	}
	body := a.get("/apps/view?tab=people&key="+url.QueryEscape(one), cookie).Body.String()
	if !strings.Contains(body, `data-state="none"`) || !strings.Contains(body, "0 of 1 person has a key") {
		t.Fatal("app page is missing slots")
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
	for _, path := range []string{"/apps/key", "/apps/edit", "/apps/delete", "/requests/x/approve", "/requests/x/decline", "/people/" + id + "/ask-passkey"} {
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
	if !strings.Contains(a.get("/invites/new", cookie).Body.String(), `name="policy_ids"`) {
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
	rec := a.postForm("/people/"+id+"/ask-passkey", nil, cookie)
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

func postIcon(t *testing.T, a *adminHarness, cookie *http.Cookie, fields map[string]string, file []byte) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	form.WriteField("csrf_token", "test-csrf-token")
	for k, v := range fields {
		form.WriteField(k, v)
	}
	if file != nil {
		part, _ := form.CreateFormFile("icon_file", "icon.png")
		part.Write(file)
	}
	form.Close()
	req := httptest.NewRequest(http.MethodPost, "/apps/edit", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "__Host-gk_csrf", Value: "test-csrf-token"})
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	a.router.ServeHTTP(rec, req)
	return rec
}

func TestAppIcons(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	fa, _ := a.h.apps.Discover(ctx, "one.example.com")
	a.h.oidcStorage.CreateClient(ctx, "grafana", "s", "Grafana", "", "", []string{"https://g.example.com/cb"})
	png := append([]byte("\x89PNG\x0D\x0A\x1A\x0A"), make([]byte, 40)...)

	for _, key := range []string{fa, "oidc:grafana"} {
		postIcon(t, a, cookie, map[string]string{"key": key}, png)
		app, _ := a.h.apps.Get(ctx, key)
		if data, mime := a.h.apps.Icon(ctx, key); !app.HasIcon || mime != "image/png" || !bytes.Equal(data, png) || !strings.HasPrefix(app.IconPath, "/app-icon/") {
			t.Fatalf("%s icon = %d bytes %q, path %q", key, len(data), mime, app.IconPath)
		}
		for problem, file := range map[string][]byte{"icon_type": []byte("<html>"), "icon_big": append(png, make([]byte, 600*1024)...)} {
			if rec := postIcon(t, a, cookie, map[string]string{"key": key}, file); !strings.Contains(adminLocation(rec), problem) {
				t.Errorf("%s: %s went to %q", key, problem, adminLocation(rec))
			}
		}
		if rec := postIcon(t, a, cookie, map[string]string{"key": key, "icon_url": "http://127.0.0.1:1/x.png"}, nil); !strings.Contains(adminLocation(rec), "icon_fetch") {
			t.Errorf("a bad address went to %q", adminLocation(rec))
		}
		if app, _ := a.h.apps.Get(ctx, key); !app.HasIcon {
			t.Errorf("%s lost its icon after a failed change", key)
		}
		postIcon(t, a, cookie, map[string]string{"key": key, "name": "Renamed"}, nil)
		if app, _ := a.h.apps.Get(ctx, key); !app.HasIcon || app.Name != "Renamed" {
			t.Errorf("%s after a rename = %+v", key, app)
		}
		postIcon(t, a, cookie, map[string]string{"key": key, "remove_icon": "1"}, nil)
		if app, _ := a.h.apps.Get(ctx, key); app.HasIcon {
			t.Errorf("%s kept a removed icon", key)
		}
	}
	var uris string
	a.db.QueryRow(`SELECT redirect_uris FROM oidc_clients WHERE client_id='grafana'`).Scan(&uris)
	if !strings.Contains(uris, "g.example.com") {
		t.Error("changing the icon lost the redirect addresses")
	}
	if rec := postIcon(t, a, cookie, map[string]string{"key": fa}, make([]byte, 5<<20)); rec.Code == http.StatusSeeOther {
		t.Error("a huge upload was accepted")
	}
}

func TestOIDCAppPage(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	post := func(form url.Values) *httptest.ResponseRecorder { return a.postForm("/apps/oidc", form, cookie) }
	for _, bad := range []url.Values{{"name": {"X"}}, {"client_id": {"x"}}, {"name": {"X"}, "client_id": {"x"}, "policy_id": {"ghost"}}} {
		if rec := post(bad); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-err") {
			t.Errorf("%v = %d", bad, rec.Code)
		}
	}
	rec := post(url.Values{"name": {"Immich"}, "client_id": {"immich"}, "client_secret": {"old"}, "redirect_uris": {"https://i.example.com/cb"}, "credentials_scopes": {"read"}})
	if adminLocation(rec) != "/apps/view?key=oidc%3Aimmich&ok=created" {
		t.Fatalf("created went to %q", adminLocation(rec))
	}
	if rec := post(url.Values{"name": {"Again"}, "client_id": {"immich"}}); !strings.Contains(rec.Body.String(), "already uses that client ID") {
		t.Error("a duplicate was not explained")
	}
	for tab, want := range map[string]string{"": "openid-configuration", "people": `id="key-grid"`, "claims": "No extra claims", "machine": `value="read"`, "nonsense": "openid-configuration"} {
		if b := a.get("/apps/view?key=oidc%3Aimmich&tab="+tab, cookie).Body.String(); !strings.Contains(b, want) || strings.Contains(b, "ZgotmplZ") {
			t.Errorf("tab %q is missing %q", tab, want)
		}
	}
	a.postForm("/apps/edit", url.Values{"key": {"oidc:immich"}, "name": {"Photos"}, "redirect_uris": {"https://a/cb\nhttps://b/cb"}}, cookie)
	a.policies(t, "staff")
	staff, _ := a.h.policies.GetByName(ctx, "staff")
	a.postForm("/apps/edit", url.Values{"key": {"oidc:immich"}, "policy_id": {staff.ID}, "hidden": {"1"}}, cookie)
	a.postForm("/apps/edit", url.Values{"key": {"oidc:immich"}, "name": {"Photos"}}, cookie)
	if app, _ := a.h.apps.Get(ctx, "oidc:immich"); app.PolicyID != staff.ID || !app.Hidden {
		t.Errorf("a partial save opened the app: %+v", app)
	}
	var name, secret, uris, scopes string
	read := func() {
		a.db.QueryRow(`SELECT name, client_secret, redirect_uris, credentials_scopes FROM oidc_clients`).Scan(&name, &secret, &uris, &scopes)
		secret, _ = auth.Unseal(secret, []byte(adminTestSecret))
	}
	if read(); name != "Photos" || secret != "old" || uris != `["https://a/cb","https://b/cb"]` || scopes != "read" {
		t.Errorf("after saving: %q %q %q %q", name, secret, uris, scopes)
	}
	a.postForm("/apps/edit", url.Values{"key": {"oidc:immich"}, "redirect_uris": {"https://a/cb"}, "client_secret": {"new"}}, cookie)
	if read(); secret != "new" {
		t.Errorf("secret = %q", secret)
	}
	a.postForm("/apps/machine", url.Values{"key": {"oidc:immich"}, "credentials_scopes": {" a   b "}}, cookie)
	if read(); scopes != "a b" || name != "Photos" {
		t.Errorf("machine access = %q", scopes)
	}
	a.postForm("/apps/oidc/immich/claims", url.Values{"claim_key": {"role"}, "value_source": {"literal"}, "literal_value": {"x"}}, cookie)
	if b := a.get("/apps/view?key=oidc%3Aimmich&tab=claims", cookie).Body.String(); !strings.Contains(b, "<b>role</b>") {
		t.Error("the claim is not listed")
	}
	fa, _ := a.h.apps.Discover(ctx, "x.example.com")
	if b := a.get("/apps/view?tab=claims&key="+url.QueryEscape(fa), cookie).Body.String(); strings.Contains(b, "Extra claims") || !strings.Contains(b, "x.example.com") {
		t.Error("a forward-auth app shows OIDC settings")
	}
	if rec := a.get("/apps/view?key=oidc%3Anope", cookie); rec.Code != http.StatusNotFound {
		t.Errorf("unknown app = %d", rec.Code)
	}
}

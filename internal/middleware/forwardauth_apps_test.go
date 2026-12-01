package middleware

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

type appsHarness struct {
	fa       *ForwardAuth
	sessions *auth.SessionStore
	conn     *sql.DB
	apps     *queries.AppStore
	policies *queries.PolicyStore
	user     string
}

func newAppsHarness(t *testing.T) *appsHarness {
	t.Helper()
	fa, sessions, conn := newUserStateHarness(t)
	fa.SetAppHosts(func(host string) bool { return strings.HasSuffix(host, ".example.com") })
	user, err := queries.NewUserStore(conn).Create(context.Background(), "u@example.com", "", false)
	if err != nil {
		t.Fatal(err)
	}
	return &appsHarness{fa, sessions, conn, queries.NewAppStore(conn), queries.NewPolicyStore(conn), user}
}

func (h *appsHarness) verify(t *testing.T, host, query string) *httptest.ResponseRecorder {
	t.Helper()
	login := httptest.NewRecorder()
	h.sessions.Create(login, httptest.NewRequest(http.MethodGet, "/", nil), auth.SessionData{UserID: h.user})
	req := httptest.NewRequest(http.MethodGet, "/auth/verify"+query, nil)
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Accept", "text/html,*/*")
	for _, c := range login.Result().Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.fa.Verify(rec, req)
	return rec
}

func (h *appsHarness) rule(t *testing.T, name string, member bool) string {
	t.Helper()
	ctx := context.Background()
	if err := h.policies.Create(ctx, name, ""); err != nil {
		t.Fatal(err)
	}
	pol, _ := h.policies.GetByName(ctx, name)
	if member {
		h.policies.AddMember(ctx, pol.ID, h.user)
	}
	return pol.ID
}

func TestVerifyRecordsAppsAndLastAccess(t *testing.T) {
	h := newAppsHarness(t)
	for _, host := range []string{"radarr.example.com", "Radarr.Example.com", "radarr.example.com:443", "radarr.example.com.", "evil.org", "auth.example.com"} {
		if rec := h.verify(t, host, ""); rec.Code != http.StatusOK {
			t.Fatalf("%s = %d", host, rec.Code)
		}
	}
	apps, err := h.apps.List(context.Background())
	if err != nil || len(apps) != 1 {
		t.Fatalf("apps = %+v, %v, want only radarr", apps, err)
	}
	a := apps[0]
	if a.Host != "radarr.example.com" || a.Name != "radarr" || a.LaunchURL != "https://radarr.example.com" || a.LastAt == 0 || a.LastUser != "u@example.com" {
		t.Errorf("app = %+v", a)
	}
	h.conn.Exec(`UPDATE app_access SET last_at=1`)
	h.verify(t, "radarr.example.com", "")
	var at int64
	h.conn.QueryRow(`SELECT last_at FROM app_access`).Scan(&at)
	if at != 1 {
		t.Error("last access was written again within five minutes")
	}
}

func TestVerifyDoesNotRecordRefusedUsers(t *testing.T) {
	h := newAppsHarness(t)
	h.rule(t, "staff", false)
	if rec := h.verify(t, "radarr.example.com", "?policy=staff"); rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rec.Code)
	}
	if apps, _ := h.apps.List(context.Background()); len(apps) != 0 {
		t.Error("a refused request recorded an app")
	}
}

func TestVerifyEnforcesTheLinkedRule(t *testing.T) {
	h := newAppsHarness(t)
	ctx := context.Background()
	in, out := h.rule(t, "in", true), h.rule(t, "out", false)
	key, _ := h.apps.Discover(ctx, "radarr.example.com")

	h.apps.SetPolicy(ctx, key, out)
	for _, host := range []string{"radarr.example.com", "RADARR.example.com", "radarr.example.com:443", "radarr.example.com.", "radarr.example.com.:443"} {
		for _, query := range []string{"", "?policy=in"} {
			rec := h.verify(t, host, query)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "/apps/ask?key=fa") {
				t.Errorf("%s%s = %d %q", host, query, rec.Code, rec.Body.String())
			}
		}
	}
	for _, host := range []string{"radarr.example.com, x", "a b", "radarr.example.com/", "x,radarr.example.com"} {
		if rec := h.verify(t, host, ""); rec.Code != http.StatusForbidden {
			t.Errorf("odd host %q = %d, want 403", host, rec.Code)
		}
	}
	h.apps.SetPolicy(ctx, key, in)
	if rec := h.verify(t, "radarr.example.com", ""); rec.Code != http.StatusOK {
		t.Errorf("member = %d", rec.Code)
	}
	if rec := h.verify(t, "radarr.example.com", "?policy=out"); rec.Code != http.StatusForbidden {
		t.Error("the policy in the address was skipped")
	}
}

func TestLinkedRuleSignsInForTheUser(t *testing.T) {
	h := newAppsHarness(t)
	ctx := context.Background()
	in := h.rule(t, "in", true)
	enc, _ := auth.EncryptSecret([]byte("pw"), []byte("0123456789abcdef0123456789abcdef"))
	h.conn.Exec(`UPDATE policies SET inject_username='guest', inject_password=? WHERE id=?`, enc, in)
	key, _ := h.apps.Discover(ctx, "radarr.example.com")
	h.apps.SetPolicy(ctx, key, in)
	if got := h.verify(t, "radarr.example.com", "").Header().Get("Authorization"); got != "Basic Z3Vlc3Q6cHc=" {
		t.Errorf("Authorization = %q", got)
	}
	if got := h.verify(t, "sonarr.example.com", "").Header().Get("Authorization"); got != "" {
		t.Errorf("another app got %q", got)
	}
}

func TestDeniedPage(t *testing.T) {
	h := newAppsHarness(t)
	ctx := context.Background()
	out := h.rule(t, "out", false)
	key, _ := h.apps.Discover(ctx, "radarr.example.com")
	h.apps.SetPolicy(ctx, key, out)
	h.apps.Update(ctx, key, "<b>Radarr</b>", false)

	rec := h.verify(t, "radarr.example.com", "")
	body := rec.Body.String()
	if rec.Code != http.StatusForbidden || !strings.Contains(body, "for &lt;b&gt;Radarr&lt;/b&gt;") || !strings.Contains(body, "Ask for a key") || !strings.Contains(body, `href="https://auth.example.com"`) {
		t.Errorf("page = %d %s", rec.Code, body)
	}
	if strings.Contains(body, "<script") || strings.Contains(body, "/static/") {
		t.Error("the page loads files that the app's address cannot serve")
	}
	h.apps.Update(ctx, key, "Radarr", true)
	if strings.Contains(h.verify(t, "radarr.example.com", "").Body.String(), "Ask for a key") {
		t.Error("a hidden app can be asked for")
	}
	if body := h.verify(t, "other.example.com", "?policy=out").Body.String(); !strings.Contains(body, "for this app") || strings.Contains(body, "Ask for a key") {
		t.Error("an unknown app offers a key")
	}
	plain := httptest.NewRecorder()
	writeDenied(plain, httptest.NewRequest(http.MethodGet, "/", nil), deniedData{})
	if plain.Code != http.StatusForbidden || strings.Contains(plain.Body.String(), "<html") {
		t.Error("an API client got a web page")
	}
}

func TestUnreadablePolicyIsRefused(t *testing.T) {
	h := newAppsHarness(t)
	h.rule(t, "in", true)
	h.rule(t, "out", false)
	for query, want := range map[string]int{
		"": 200, "?policy=in": 200, "?policy=out": 403, "?policy=": 403, "?policy": 403, "?policy=in&policy=out": 403,
		"?policy=out%zz": 403, "?a;b&policy=out": 403, "?policy=out;x": 403, "?policy=%": 403,
	} {
		if rec := h.verify(t, "radarr.example.com", query); rec.Code != want {
			t.Errorf("%q = %d, want %d", query, rec.Code, want)
		}
	}
}

func TestInjectedLoginIsOnlyForApps(t *testing.T) {
	h := newAppsHarness(t)
	in := h.rule(t, "in", true)
	enc, _ := auth.EncryptSecret([]byte("pw"), []byte("0123456789abcdef0123456789abcdef"))
	h.conn.Exec(`UPDATE policies SET inject_username='guest', inject_password=? WHERE id=?`, enc, in)
	own := strings.TrimPrefix(h.fa.baseURL, "https://")
	for host, want := range map[string]bool{"radarr.example.com": true, "": false, own: false, strings.ToUpper(own) + ":443": false, own + ".": false, "bad host": false} {
		if got := h.verify(t, host, "?policy=in").Header().Get("Authorization") != ""; got != want {
			t.Errorf("host %q got the login = %v, want %v", host, got, want)
		}
	}
}

func TestInjectedLoginIsNotForThePublicAddress(t *testing.T) {
	h := newAppsHarness(t)
	in := h.rule(t, "in", true)
	enc, _ := auth.EncryptSecret([]byte("pw"), []byte("0123456789abcdef0123456789abcdef"))
	h.conn.Exec(`UPDATE policies SET inject_username='guest', inject_password=? WHERE id=?`, enc, in)
	login := httptest.NewRecorder()
	h.sessions.Create(login, httptest.NewRequest(http.MethodGet, "/", nil), auth.SessionData{UserID: h.user})
	own := strings.TrimPrefix(h.fa.baseURL, "https://")
	for host, want := range map[string]bool{own: false, strings.ToUpper(own): false, own + ":443": false, own + ".": false, own + ".:443": false, own + ":80": false, "gatekeeper:8282": true, own + ":8282": true} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/verify?policy=in", nil)
		req.Header.Set("X-Forwarded-Host", "radarr.example.com")
		req.AddCookie(login.Result().Cookies()[0])
		rec := httptest.NewRecorder()
		h.fa.Verify(rec, req)
		if got := rec.Header().Get("Authorization") != ""; got != want {
			t.Errorf("sent to %q got the login = %v, want %v", host, got, want)
		}
	}
}

func TestGroupsHeaderIsAlwaysSet(t *testing.T) {
	h := newAppsHarness(t)
	if _, ok := h.verify(t, "radarr.example.com", "").Header()["X-Auth-Groups"]; !ok {
		t.Error("X-Auth-Groups is missing for a user without groups")
	}
}

func TestHandoffSessionOnlyWorksOnItsHost(t *testing.T) {
	h := newAppsHarness(t)
	login := httptest.NewRecorder()
	h.sessions.CreateForHost(login, httptest.NewRequest(http.MethodGet, "/", nil), auth.SessionData{UserID: h.user}, "radarr.example.com", auth.Parent{Started: time.Now()})
	for host, want := range map[string]int{"radarr.example.com": 200, "Radarr.example.com": 200, "sonarr.example.com": 302, "": 302} {
		req := httptest.NewRequest(http.MethodGet, "/auth/verify", nil)
		req.Header.Set("X-Forwarded-Host", host)
		req.AddCookie(login.Result().Cookies()[0])
		rec := httptest.NewRecorder()
		h.fa.Verify(rec, req)
		if rec.Code != want {
			t.Errorf("%q = %d, want %d", host, rec.Code, want)
		}
	}
}

func TestRuleParameter(t *testing.T) {
	h := newAppsHarness(t)
	in := h.rule(t, "in", true)
	h.rule(t, "out", false)
	for query, want := range map[string]int{
		"?rule=in": 200, "?rule=out": 403, "?rule=missing": 403, "?rule=": 403, "?rule": 403, "?policy=in": 200, "?policy=out": 403,
		"?rule=in&rule=out": 403, "?rule=in&policy=out": 403, "?policy=in&rule=out": 403, "?rule=in&policy=in": 403,
		"?rule=in&policy=": 403, "?policy=in&rule=": 403, "?rule=out%zz": 403, "?a;b&rule=out": 403,
	} {
		if rec := h.verify(t, "radarr.example.com", query); rec.Code != want {
			t.Errorf("%q = %d, want %d", query, rec.Code, want)
		}
	}
	enc, _ := auth.EncryptSecret([]byte("pw"), []byte("0123456789abcdef0123456789abcdef"))
	h.conn.Exec(`UPDATE policies SET inject_username='guest', inject_password=? WHERE id=?`, enc, in)
	if h.verify(t, "radarr.example.com", "?rule=in").Header().Get("Authorization") == "" {
		t.Error("?rule= does not sign in to the app")
	}
}

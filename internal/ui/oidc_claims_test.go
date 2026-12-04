package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func (f *oidcFlow) issued(t *testing.T, userID, scope string) (idToken, userinfo map[string]any) {
	t.Helper()
	rec := f.authorize("/authorize?client_id=app&response_type=code&state=s&scope=" + url.QueryEscape(scope) + "&redirect_uri=" + url.QueryEscape("https://app.example.com/cb"))
	_, reqID, _ := strings.Cut(location(rec), "oidc_request=")
	var browser *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-gk_oidc" {
			browser = c
		}
	}
	req := newPostRequest("/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {f.code(t, reqID, browser, f.signIn(t, userID))}, "redirect_uri": {"https://app.example.com/cb"},
		"client_id": {"app"}, "client_secret": {"secret"},
	})
	rec = httptest.NewRecorder()
	f.provider.ServeHTTP(rec, req)
	var token struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
	}
	json.Unmarshal(rec.Body.Bytes(), &token)
	if token.ID == "" {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	idToken = f.claims(t, token.ID)
	req = httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+token.Access)
	rec = httptest.NewRecorder()
	f.provider.ServeHTTP(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &userinfo); err != nil {
		t.Fatalf("userinfo: %d %s", rec.Code, rec.Body)
	}
	return idToken, userinfo
}

func (f *oidcFlow) mustExec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestIDTokenAndUserinfoCarryTheSameClaims(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	f.mustExec(t, `UPDATE users SET display_name='Ann Example', email_verified=1 WHERE id=?`, id)
	f.mustExec(t, `INSERT INTO groups (id,name,created_at) VALUES ('g1','media',0),('g2','admins',0)`)
	f.mustExec(t, `INSERT INTO group_members (group_id,user_id) VALUES ('g1',?),('g2',?)`, id, id)
	f.mustExec(t, `INSERT INTO client_claims (id,client_id,claim_key,value_source,created_at) VALUES
		('1','app','role','literal:viewer',0),('2','app','uid','user.id',0),('3','app','roles','groups',0),
		('4','app','email','literal:boss@example.com',0),('5','app','Email','literal:boss@example.com',0),
		('6','app','sub','literal:boss',0),('7','other','secret','literal:x',0)`)

	want := map[string]any{
		"sub": id, "email": "a@example.com", "email_verified": true, "name": "Ann Example", "preferred_username": "a@example.com",
		"groups": []any{"admins", "media"}, "roles": []any{"admins", "media"}, "role": "viewer", "uid": id, "Email": nil, "secret": nil,
	}
	idToken, userinfo := f.issued(t, id, "openid email profile")
	for key, value := range want {
		if !reflect.DeepEqual(idToken[key], value) {
			t.Errorf("ID token %s = %v, want %v", key, idToken[key], value)
		}
		if !reflect.DeepEqual(userinfo[key], value) {
			t.Errorf("userinfo %s = %v, want %v", key, userinfo[key], value)
		}
	}
	if idToken["iss"] != "https://auth.example.com" || !reflect.DeepEqual(idToken["aud"], []any{"app"}) {
		t.Errorf("iss = %v, aud = %v", idToken["iss"], idToken["aud"])
	}
}

func TestClaimsFollowTheScopes(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	f.mustExec(t, `UPDATE users SET display_name='Ann' WHERE id=?`, id)
	for scope, want := range map[string][]string{"openid": nil, "openid email": {"email"}, "openid profile groups": {"name", "preferred_username"}} {
		idToken, userinfo := f.issued(t, id, scope)
		for _, got := range []map[string]any{idToken, userinfo} {
			var have []string
			for _, key := range []string{"email", "email_verified", "name", "preferred_username"} {
				if _, ok := got[key]; ok {
					have = append(have, key)
				}
			}
			if !reflect.DeepEqual(have, want) {
				t.Errorf("scope %q gave %v, want %v", scope, have, want)
			}
			if !reflect.DeepEqual(got["groups"], []any{}) {
				t.Errorf("scope %q groups = %v", scope, got["groups"])
			}
		}
	}
}

func TestExtraClaimReplacesTheUsername(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	f.mustExec(t, `UPDATE users SET display_name='Ann' WHERE id=?`, id)
	f.mustExec(t, `INSERT INTO client_claims (id,client_id,claim_key,value_source,created_at) VALUES ('1','app','preferred_username','user.display_name',0),('2','app','name','literal:Guest',0)`)
	idToken, userinfo := f.issued(t, id, "openid profile")
	for _, got := range []map[string]any{idToken, userinfo} {
		if got["preferred_username"] != "Ann" || got["name"] != "Guest" {
			t.Errorf("preferred_username = %v, name = %v", got["preferred_username"], got["name"])
		}
	}
}

func TestDiscoveryListsWhatWorks(t *testing.T) {
	f := newOIDCFlow(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	req.Header.Set("Origin", "https://spa.example.com")
	rec := httptest.NewRecorder()
	f.provider.ServeHTTP(rec, req)
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for key, want := range map[string]any{
		"issuer":                                "https://auth.example.com",
		"userinfo_endpoint":                     "https://auth.example.com/userinfo",
		"device_authorization_endpoint":         nil,
		"response_types_supported":              []any{"code"},
		"grant_types_supported":                 []any{"authorization_code", "refresh_token", "client_credentials"},
		"scopes_supported":                      []any{"openid", "profile", "email", "offline_access"},
		"token_endpoint_auth_methods_supported": []any{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":      []any{"S256"},
	} {
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("%s = %v, want %v", key, got[key], want)
		}
	}
	if rec.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Error("discovery cannot be read by a web app")
	}
}

func (u *uiHarness) emailVerified(t *testing.T, id string) bool {
	t.Helper()
	verified, err := u.h.users.EmailVerified(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func TestResetByEmailVerifiesTheAddress(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "correct-horse-battery")
	form := url.Values{"token": {"wrong"}, "password": {"another-horse-battery"}, "confirm": {"another-horse-battery"}}
	u.postForm("/reset-password", form)
	if u.emailVerified(t, id) {
		t.Fatal("a wrong link verified the address")
	}
	token, _ := u.h.resetStore.IssueToken(context.Background(), id)
	form.Set("token", token)
	u.postForm("/reset-password", form)
	if !u.emailVerified(t, id) {
		t.Fatal("the link from the email did not verify the address")
	}
}

func TestSocialSignInVerifiesOnlyTheSameAddress(t *testing.T) {
	u, id, social := socialUser(t)
	u.db.Exec(`UPDATE users SET email='other@example.com' WHERE id=?`, id)
	social()
	if u.emailVerified(t, id) {
		t.Fatal("another address was verified")
	}
	u.db.Exec(`UPDATE users SET email='Attacker@evil.com' WHERE id=?`, id)
	social()
	if !u.emailVerified(t, id) {
		t.Fatal("the same address was not verified")
	}
}

func TestSignInWithAUsername(t *testing.T) {
	for claim, want := range map[string]string{"email": "a@example.com", "username": "ann"} {
		f := newOIDCFlow(t)
		id := f.addUser(t, "a@example.com", "")
		f.mustExec(t, `UPDATE users SET username='ann' WHERE id=?`, id)
		f.mustExec(t, `UPDATE oidc_clients SET username_claim=? WHERE client_id='app'`, claim)
		idToken, userinfo := f.issued(t, id, "openid email profile")
		if idToken["preferred_username"] != want || userinfo["preferred_username"] != want || userinfo["email"] != "a@example.com" {
			t.Errorf("%s: ID token %v, userinfo %v", claim, idToken["preferred_username"], userinfo)
		}
	}
}

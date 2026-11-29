package ui

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"
	gkmiddleware "github.com/chr0nzz/gatekeeper/internal/middleware"
	oidcstore "github.com/chr0nzz/gatekeeper/internal/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const (
	flowVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	flowChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

type oidcFlow struct {
	*uiHarness
	provider http.Handler
}

func newOIDCFlow(t *testing.T) *oidcFlow {
	t.Helper()
	u := newUIHarness(t)
	provider, err := op.NewProvider(&op.Config{CryptoKey: [32]byte{1}, GrantTypeRefreshToken: true}, u.h.oidcStorage, op.StaticIssuer("https://auth.example.com"), op.WithAllowInsecure())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.db.Exec(`INSERT INTO oidc_clients (id, client_id, client_secret, redirect_uris, name, created_at) VALUES ('c1','app','secret','["https://app.example.com/cb"]','App',0)`); err != nil {
		t.Fatal(err)
	}
	return &oidcFlow{uiHarness: u, provider: provider}
}

func (f *oidcFlow) authorize(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	oidcstore.BindBrowser(f.provider).ServeHTTP(rec, req)
	return rec
}

func (f *oidcFlow) start(t *testing.T, extra string) (id string, browser *http.Cookie) {
	t.Helper()
	rec := f.authorize("/authorize?client_id=app&response_type=code&scope=openid+email+offline_access&state=s&redirect_uri=" + url.QueryEscape("https://app.example.com/cb") +
		"&code_challenge_method=S256&code_challenge=" + flowChallenge + extra)
	_, id, _ = strings.Cut(location(rec), "oidc_request=")
	if id == "" {
		t.Fatalf("authorize went to %q: %s", location(rec), rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-gk_oidc" {
			browser = c
		}
	}
	if browser == nil || !browser.HttpOnly || !browser.Secure {
		t.Fatalf("browser cookie = %+v", browser)
	}
	return id, browser
}

func (f *oidcFlow) visit(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *oidcFlow) code(t *testing.T, id string, browser, session *http.Cookie) string {
	t.Helper()
	next := location(f.visit("/login?oidc_request="+id, browser, session))
	if !strings.HasPrefix(next, "/authorize/callback?id=") {
		t.Fatalf("login went to %q", next)
	}
	to, _ := url.Parse(location(f.authorize(next, browser)))
	if to.Host != "app.example.com" || to.Query().Get("code") == "" {
		t.Fatalf("callback went to %q", to)
	}
	return to.Query().Get("code")
}

func (f *oidcFlow) exchange(code string) (int, string) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://app.example.com/cb"}, "code_verifier": {flowVerifier}}
	req := newPostRequest("/oauth/token", form)
	req.SetBasicAuth("app", "secret")
	rec := httptest.NewRecorder()
	f.provider.ServeHTTP(rec, req)
	var body struct {
		AccessToken string `json:"access_token"`
	}
	json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body.AccessToken
}

func TestAppSignInWorksOnce(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	reqID, browser := f.start(t, "")
	code := f.code(t, reqID, browser, f.signIn(t, id))

	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if status, token := f.exchange(code); status == http.StatusOK && token != "" {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("a code was exchanged %d times", ok.Load())
	}
}

func TestRequestIDIsNotACode(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	reqID, browser := f.start(t, "")
	if status, _ := f.exchange(reqID); status == http.StatusOK {
		t.Fatal("an unfinished request ID was exchanged")
	}
	code := f.code(t, reqID, browser, f.signIn(t, id))
	if status, _ := f.exchange(reqID); status == http.StatusOK {
		t.Fatal("a finished request ID was exchanged")
	}
	if status, _ := f.exchange(code); status != http.StatusOK {
		t.Fatalf("the real code failed with %d", status)
	}
}

func TestIDTokenHintDoesNotChooseTheUser(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	reqID, browser := f.start(t, "")
	code := f.code(t, reqID, browser, f.signIn(t, id))
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://app.example.com/cb"}, "code_verifier": {flowVerifier}}
	req := newPostRequest("/oauth/token", form)
	req.SetBasicAuth("app", "secret")
	rec := httptest.NewRecorder()
	f.provider.ServeHTTP(rec, req)
	var body struct {
		IDToken string `json:"id_token"`
	}
	json.Unmarshal(rec.Body.Bytes(), &body)
	if body.IDToken == "" {
		t.Fatalf("no id token: %s", rec.Body)
	}
	hinted, _ := f.start(t, "&id_token_hint="+url.QueryEscape(body.IDToken))
	var set int
	f.db.QueryRow(`SELECT COUNT(*) FROM oidc_auth_requests WHERE id=? AND user_id IS NOT NULL`, hinted).Scan(&set)
	if set != 0 {
		t.Fatal("id_token_hint put a user on the request")
	}
}

func TestAppSignInStaysInItsBrowser(t *testing.T) {
	f := newOIDCFlow(t)
	victim := f.signIn(t, f.addUser(t, "victim@example.com", ""))
	reqID, attacker := f.start(t, "")
	_, other := f.start(t, "")

	for _, cookies := range [][]*http.Cookie{{victim}, {victim, other}} {
		if next := location(f.visit("/login?oidc_request="+reqID, cookies...)); next != "/" {
			t.Fatalf("another browser went to %q", next)
		}
	}
	var done int
	f.db.QueryRow(`SELECT done FROM oidc_auth_requests WHERE id=?`, reqID).Scan(&done)
	if done != 0 {
		t.Fatal("another browser finished the request")
	}

	next := location(f.visit("/login?oidc_request="+reqID, attacker, victim))
	for _, path := range []string{next, next + "&id=x&id=" + reqID} {
		for _, cookies := range [][]*http.Cookie{nil, {other}} {
			if to := location(f.authorize(path, cookies...)); strings.Contains(to, "code=") {
				t.Fatalf("another browser got a code: %q", to)
			}
		}
	}
}

func TestCodeStopsWorkingWhenAccessEnds(t *testing.T) {
	for name, end := range map[string]func(f *oidcFlow, id string){
		"disabled":     func(f *oidcFlow, id string) { f.db.Exec(`UPDATE users SET disabled=1 WHERE id=?`, id) },
		"revoked":      func(f *oidcFlow, id string) { f.h.revokeUserAccess(context.Background(), id, "") },
		"outside rule": func(f *oidcFlow, id string) { f.db.Exec(`UPDATE oidc_clients SET policy_id='none'`) },
		"app deleted":  func(f *oidcFlow, id string) { f.h.oidcStorage.DeleteClient(context.Background(), "app") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newOIDCFlow(t)
			id := f.addUser(t, "a@example.com", "")
			reqID, browser := f.start(t, "")
			code := f.code(t, reqID, browser, f.signIn(t, id))
			end(f, id)
			if status, _ := f.exchange(code); status == http.StatusOK {
				t.Fatal("the code still worked")
			}
		})
	}
}

func TestDeletedAppLosesItsTokens(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	reqID, browser := f.start(t, "")
	_, token := f.exchange(f.code(t, reqID, browser, f.signIn(t, id)))
	userinfo := func() int {
		req := newGetRequest("/userinfo")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		f.provider.ServeHTTP(rec, req)
		return rec.Code
	}
	if userinfo() != http.StatusOK {
		t.Fatal("the token never worked")
	}
	if err := f.h.oidcStorage.DeleteClient(context.Background(), "app"); err != nil {
		t.Fatal(err)
	}
	f.db.Exec(`INSERT INTO oidc_clients (id, client_id, client_secret, redirect_uris, name, created_at) VALUES ('c2','app','secret','[]','App',0)`)
	if userinfo() == http.StatusOK {
		t.Fatal("a deleted app kept its token")
	}
}

func TestQRSignInFinishesInTheStartingBrowser(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	reqID, browser := f.start(t, "")
	begun := uiQRBegin(t, f.uiHarness, "?oidc_request="+reqID)
	uiQRApprove(t, f.uiHarness, begun.token, id)
	body := uiQRStatus(t, f.visit("/login/qr/poll?token="+begun.token, begun.binding, browser))
	if !strings.HasPrefix(body["redirect"], "/authorize/callback?id="+reqID) {
		t.Fatalf("QR sign-in = %v", body)
	}
}

func TestEmailCodeSignInFinishesInTheStartingBrowser(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "correct-horse-battery")
	reqID, browser := f.start(t, "")
	session := secPendingCookie(t, f.uiHarness, id, auth.SessionData{UserID: id, PendingOTP: true, OIDCRequestID: reqID, LoginMethod: "password"})
	code, _ := f.otps.Issue(context.Background(), id, auth.OTPAfterPassword)
	req := newPostRequest("/login/otp", url.Values{"code": {code}, "csrf_token": {"x"}})
	for _, c := range []*http.Cookie{session, browser, {Name: gkmiddleware.CSRFCookie, Value: "x"}} {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if !strings.HasPrefix(location(rec), "/authorize/callback?id="+reqID) {
		t.Fatalf("email code sign-in went to %q", location(rec))
	}
}

func TestFailedExchangeKeepsTheCode(t *testing.T) {
	f := newOIDCFlow(t)
	reqID, browser := f.start(t, "")
	code := f.code(t, reqID, browser, f.signIn(t, f.addUser(t, "a@example.com", "")))
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://app.example.com/cb"}, "code_verifier": {flowVerifier}}
	req := newPostRequest("/oauth/token", form)
	req.SetBasicAuth("app", "wrong")
	f.provider.ServeHTTP(httptest.NewRecorder(), req)
	if status, _ := f.exchange(code); status != http.StatusOK {
		t.Fatalf("the code was lost, %d", status)
	}
}

func TestPostedAuthorizeKeepsTheBrowser(t *testing.T) {
	f := newOIDCFlow(t)
	req := newPostRequest("/authorize", url.Values{"client_id": {"app"}, "state": {"a b"}})
	rec := httptest.NewRecorder()
	oidcstore.BindBrowser(f.provider).ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || location(rec) != "/authorize?client_id=app&state=a+b" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("posted authorize = %d %q", rec.Code, location(rec))
	}
}

type flowTokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	ID      string `json:"id_token"`
}

func (f *oidcFlow) token(form url.Values, secret string) (int, flowTokens) {
	req := newPostRequest("/oauth/token", form)
	req.SetBasicAuth("app", secret)
	rec := httptest.NewRecorder()
	f.provider.ServeHTTP(rec, req)
	var out flowTokens
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (f *oidcFlow) signInForRefresh(t *testing.T) (userID string, tokens flowTokens) {
	t.Helper()
	userID = f.addUser(t, "a@example.com", "")
	reqID, browser := f.start(t, "")
	status, tokens := f.token(url.Values{"grant_type": {"authorization_code"}, "code": {f.code(t, reqID, browser, f.signIn(t, userID))}, "redirect_uri": {"https://app.example.com/cb"}, "code_verifier": {flowVerifier}}, "secret")
	if status != http.StatusOK || tokens.Refresh == "" {
		t.Fatalf("sign-in = %d, refresh %q", status, tokens.Refresh)
	}
	return userID, tokens
}

func refreshForm(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
}

func TestRefreshTokenRotates(t *testing.T) {
	f := newOIDCFlow(t)
	_, first := f.signInForRefresh(t)
	for _, secret := range []string{"", "wrong"} {
		if status, _ := f.token(refreshForm(first.Refresh), secret); status == http.StatusOK {
			t.Fatalf("secret %q was accepted", secret)
		}
	}
	var ends, signedIn int64
	f.db.Exec(`UPDATE oidc_tokens SET refresh_expires=refresh_expires-1000, auth_time=auth_time-1000`)
	f.db.QueryRow(`SELECT refresh_expires, auth_time FROM oidc_tokens`).Scan(&ends, &signedIn)
	status, second := f.token(refreshForm(first.Refresh), "secret")
	if status != http.StatusOK || second.Refresh == "" || second.Refresh == first.Refresh || second.Access == "" || second.ID == "" {
		t.Fatalf("refresh = %d %+v", status, second)
	}
	var rows int
	var gotEnds, gotSignedIn int64
	f.db.QueryRow(`SELECT COUNT(*), MAX(refresh_expires), MAX(auth_time) FROM oidc_tokens`).Scan(&rows, &gotEnds, &gotSignedIn)
	if rows != 1 || gotEnds != ends || gotSignedIn != signedIn {
		t.Errorf("after refresh: %d rows, ends %d want %d, signed in %d want %d", rows, gotEnds, ends, gotSignedIn, signedIn)
	}
	for _, used := range []string{first.Refresh, "", "x"} {
		if status, _ := f.token(refreshForm(used), "secret"); status == http.StatusOK {
			t.Errorf("%q was accepted", used)
		}
	}
	var raw string
	f.db.QueryRow(`SELECT access_token||refresh_token FROM oidc_tokens`).Scan(&raw)
	if strings.Contains(raw, second.Refresh) {
		t.Error("the token is readable in the database")
	}

	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if status, _ := f.token(refreshForm(second.Refresh), "secret"); status == http.StatusOK {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Errorf("one token was used %d times", ok.Load())
	}
}

func TestRefreshStopsWhenAccessEnds(t *testing.T) {
	for name, end := range map[string]func(f *oidcFlow, id string){
		"disabled":     func(f *oidcFlow, id string) { f.db.Exec(`UPDATE users SET disabled=1 WHERE id=?`, id) },
		"revoked":      func(f *oidcFlow, id string) { f.h.revokeUserAccess(context.Background(), id, "") },
		"outside rule": func(f *oidcFlow, id string) { f.db.Exec(`UPDATE oidc_clients SET policy_id='none'`) },
		"app deleted":  func(f *oidcFlow, id string) { f.h.oidcStorage.DeleteClient(context.Background(), "app") },
		"too old":      func(f *oidcFlow, id string) { f.db.Exec(`UPDATE oidc_tokens SET refresh_expires=1`) },
		"new secret":   func(f *oidcFlow, id string) { f.db.Exec(`UPDATE oidc_clients SET client_secret='other'`) },
		"other app": func(f *oidcFlow, id string) {
			f.db.Exec(`UPDATE oidc_tokens SET client_id='other'`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOIDCFlow(t)
			id, tokens := f.signInForRefresh(t)
			end(f, id)
			if status, _ := f.token(refreshForm(tokens.Refresh), "secret"); status == http.StatusOK {
				t.Fatal("the token still worked")
			}
		})
	}
}

func TestRefreshFollowsTheSessionLimit(t *testing.T) {
	f := newOIDCFlow(t)
	f.h.oidcStorage.SetRefreshLife(func() time.Duration { return time.Hour })
	f.signInForRefresh(t)
	var ends int64
	f.db.QueryRow(`SELECT refresh_expires FROM oidc_tokens`).Scan(&ends)
	if left := time.Until(time.Unix(ends, 0)); left > time.Hour {
		t.Errorf("refresh works for %v", left)
	}
}

func (f *oidcFlow) claims(t *testing.T, idToken string) map[string]any {
	t.Helper()
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		t.Fatalf("id token = %q", idToken)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	json.Unmarshal(raw, &out)
	return out
}

func TestTokensCarryTheUserAndScopes(t *testing.T) {
	f := newOIDCFlow(t)
	id, first := f.signInForRefresh(t)
	_, second := f.token(refreshForm(first.Refresh), "secret")
	for name, tokens := range map[string]flowTokens{"sign-in": first, "refresh": second} {
		c := f.claims(t, tokens.ID)
		if c["sub"] != id || c["iss"] != "https://auth.example.com" || c["azp"] != "app" {
			t.Errorf("%s: id token = %v", name, c)
		}
	}
	req := newGetRequest("/userinfo")
	req.Header.Set("Authorization", "Bearer "+second.Access)
	rec := httptest.NewRecorder()
	f.provider.ServeHTTP(rec, req)
	var info map[string]any
	json.Unmarshal(rec.Body.Bytes(), &info)
	if info["sub"] != id || info["email"] != "a@example.com" {
		t.Errorf("userinfo = %v", info)
	}
}

func TestNoRefreshTokenUnlessAsked(t *testing.T) {
	f := newOIDCFlow(t)
	id := f.addUser(t, "a@example.com", "")
	rec := f.authorize("/authorize?client_id=app&response_type=code&scope=openid+profile+email&state=s&redirect_uri=" + url.QueryEscape("https://app.example.com/cb") + "&code_challenge_method=S256&code_challenge=" + flowChallenge)
	_, reqID, _ := strings.Cut(location(rec), "oidc_request=")
	var browser *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-gk_oidc" {
			browser = c
		}
	}
	status, tokens := f.token(url.Values{"grant_type": {"authorization_code"}, "code": {f.code(t, reqID, browser, f.signIn(t, id))}, "redirect_uri": {"https://app.example.com/cb"}, "code_verifier": {flowVerifier}}, "secret")
	if status != http.StatusOK || tokens.Refresh != "" || f.claims(t, tokens.ID)["sub"] != id {
		t.Fatalf("sign-in = %d %+v", status, tokens)
	}
}

func TestNarrowRefreshStillRotates(t *testing.T) {
	f := newOIDCFlow(t)
	_, first := f.signInForRefresh(t)
	form := refreshForm(first.Refresh)
	form.Set("scope", "openid")
	status, second := f.token(form, "secret")
	if status != http.StatusOK || second.Refresh == "" {
		t.Fatalf("narrow refresh = %d %+v", status, second)
	}
	if status, _ := f.token(refreshForm(first.Refresh), "secret"); status == http.StatusOK {
		t.Error("the old token still works")
	}
	form = refreshForm(second.Refresh)
	form.Set("scope", "openid email")
	if status, _ := f.token(form, "secret"); status == http.StatusOK {
		t.Error("a narrowed token got its scopes back")
	}
}

func TestRevokeRacesWithRefresh(t *testing.T) {
	f := newOIDCFlow(t)
	id, tokens := f.signInForRefresh(t)
	for range 60 {
		f.db.Exec(`DELETE FROM oidc_tokens`)
		now := time.Now().Unix()
		f.db.Exec(`INSERT INTO oidc_tokens (id, auth_request_id, client_id, user_id, access_token, refresh_token, scopes, created_at, access_expires, refresh_expires, auth_time) VALUES ('t','a','app',?,'x',?,'["openid","offline_access"]',?,?,?,?)`,
			id, auth.HashToken(tokens.Refresh), now, now+900, now+9000, now)
		var wg sync.WaitGroup
		wg.Go(func() { f.token(refreshForm(tokens.Refresh), "secret") })
		wg.Go(func() { f.h.oidcStorage.RevokeUserTokens(context.Background(), id) })
		wg.Wait()
		var left int
		f.db.QueryRow(`SELECT COUNT(*) FROM oidc_tokens`).Scan(&left)
		if left != 0 {
			t.Fatal("a token outlived the revoke")
		}
	}
}

func TestRevokeEndpoint(t *testing.T) {
	f := newOIDCFlow(t)
	_, tokens := f.signInForRefresh(t)
	for _, token := range []string{tokens.Access, tokens.Refresh, tokens.Refresh} {
		req := newPostRequest("/revoke", url.Values{"token": {token}})
		req.SetBasicAuth("app", "secret")
		rec := httptest.NewRecorder()
		f.provider.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("revoke = %d %s", rec.Code, rec.Body)
		}
	}
	if status, _ := f.token(refreshForm(tokens.Refresh), "secret"); status == http.StatusOK {
		t.Error("a revoked token still works")
	}
}

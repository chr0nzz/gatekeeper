package ui

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/pquerna/otp/totp"
)

const (
	testVerifier = "verifier-verifier-verifier-verifier-verifier"
	testState    = "state-state-state-state"
)

func testChallenge() string {
	sum := sha256.Sum256([]byte(testVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (u *uiHarness) api(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	req.Header.Set("User-Agent", "GateKeeperApp/1.0.0 (iPhone; iOS 27.2)")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	u.router.ServeHTTP(rec, req)
	out := map[string]any{}
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (u *uiHarness) appCode(t *testing.T, cookie *http.Cookie) string {
	t.Helper()
	rec := u.postForm("/app/authorize", url.Values{"challenge": {testChallenge()}, "state": {testState}, "answer": {"yes"}}, cookie)
	loc, err := url.Parse(location(rec))
	if err != nil || loc.Scheme != "dev.xyzlab.gatekeeper" || loc.Query().Get("state") != testState || loc.Query().Get("code") == "" {
		t.Fatalf("authorize answered %d %q", rec.Code, location(rec))
	}
	return loc.Query().Get("code")
}

func (u *uiHarness) appToken(t *testing.T, userID string) string {
	t.Helper()
	code := u.appCode(t, u.signIn(t, userID))
	status, out := u.api(t, http.MethodPost, "/app/api/token", "", map[string]string{"code": code, "verifier": testVerifier})
	if status != http.StatusOK {
		t.Fatalf("token answered %d %v", status, out)
	}
	return out["token"].(string)
}

func TestAppSignIn(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	status, out := u.api(t, http.MethodGet, "/app/api/state", token, nil)
	if status != http.StatusOK || out["user"].(map[string]any)["email"] != "a@example.com" {
		t.Fatalf("state answered %d %v", status, out)
	}
	for _, d := range out["devices"].([]any) {
		if d := d.(map[string]any); d["current"] == true && d["name"] != "GateKeeper app · iOS" {
			t.Errorf("device name = %v", d["name"])
		}
	}
	if u.auditCount("login.app") != 1 {
		t.Error("app sign-in was not logged")
	}
}

func TestAppCodeIsBoundAndSingleUse(t *testing.T) {
	u := newUIHarness(t)
	cookie := u.signIn(t, u.addUser(t, "a@example.com", "password-one"))
	code := u.appCode(t, cookie)
	redeem := func(code, verifier string) int {
		status, _ := u.api(t, http.MethodPost, "/app/api/token", "", map[string]string{"code": code, "verifier": verifier})
		return status
	}
	if redeem(code, "another-verifier") != http.StatusBadRequest {
		t.Fatal("a code was redeemed with the wrong verifier")
	}
	if redeem(code, testVerifier) != http.StatusOK {
		t.Fatal("the right verifier was refused")
	}
	if redeem(code, testVerifier) != http.StatusBadRequest {
		t.Fatal("a code was redeemed twice")
	}
	expired := u.appCode(t, cookie)
	u.db.Exec(`UPDATE app_grants SET expires_at=?`, time.Now().Add(-time.Second).Unix())
	if redeem(expired, testVerifier) != http.StatusBadRequest {
		t.Fatal("an expired code was redeemed")
	}
	orphan := u.appCode(t, cookie)
	u.db.Exec(`DELETE FROM sessions`)
	if redeem(orphan, testVerifier) != http.StatusBadRequest {
		t.Fatal("a code outlived the session that made it")
	}
}

func TestAppAuthorizeNeedsAFinishedSignInAndCSRF(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	q := url.Values{"challenge": {testChallenge()}, "state": {testState}}
	if loc := location(u.get("/app/authorize?" + q.Encode())); !strings.HasPrefix(loc, "/login?redirect_uri=%2Fapp%2Fauthorize") {
		t.Errorf("signed out: %q", loc)
	}
	for _, data := range []auth.SessionData{{UserID: id, PendingOTP: true}, {UserID: id, PendingTOTP: true}} {
		rec := newRecorder()
		u.sessions.Create(rec, newGetRequest("/"), data)
		q.Set("answer", "yes")
		if loc := location(u.postForm("/app/authorize", q, rec.Result().Cookies()[0])); !strings.HasPrefix(loc, "/login") {
			t.Errorf("half signed in: %q", loc)
		}
	}
	cookie := u.signIn(t, id)
	q.Set("csrf_token", "wrong")
	if rec := u.postForm("/app/authorize", q, cookie); rec.Code != http.StatusForbidden {
		t.Errorf("without CSRF: %d", rec.Code)
	}
	for _, bad := range []url.Values{
		{"challenge": {"short"}, "state": {testState}},
		{"challenge": {testChallenge()}, "state": {"x"}},
	} {
		if rec := u.get("/app/authorize?"+bad.Encode(), cookie); rec.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, rec.Code)
		}
	}
	no := u.postForm("/app/authorize", url.Values{"challenge": {testChallenge()}, "state": {testState}, "answer": {"no"}}, cookie)
	if strings.Contains(location(no), "code=") || !strings.Contains(location(no), "error=denied") {
		t.Errorf("No answered %q", location(no))
	}
}

func TestAppLoginReturnsToTheAppAndHidesSignUp(t *testing.T) {
	u := newUIHarness(t)
	u.set(t, "registration_mode", "open")
	target := appAuthorizeURL(testChallenge(), testState)
	if !strings.Contains(u.get("/login").Body.String(), "Make an account") {
		t.Fatal("sign-up is not offered at all")
	}
	if strings.Contains(u.get("/login?redirect_uri="+url.QueryEscape(target)).Body.String(), "Make an account") {
		t.Error("sign-up is offered to the app")
	}
	cookie := u.signIn(t, u.addUser(t, "a@example.com", "password-one"))
	if loc := location(u.get("/login?redirect_uri="+url.QueryEscape(target), cookie)); loc != target {
		t.Errorf("signed in, sent to %q", loc)
	}
}

func TestAppTokenAndCookieDoNotMix(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	if rec := u.get("/security", &http.Cookie{Name: "gk_session", Value: token}); rec.Code == http.StatusOK {
		t.Error("an app token worked as a browser cookie")
	}
	req := newGetRequest("/")
	req.AddCookie(&http.Cookie{Name: "gk_session", Value: token})
	if data, _, _ := u.sessions.GetForHost(req, "app.example.com"); data != nil {
		t.Error("an app token opened a protected app")
	}
	cookie := u.signIn(t, id)
	if status, _ := u.api(t, http.MethodGet, "/app/api/state", cookie.Value, nil); status != http.StatusUnauthorized {
		t.Error("a browser cookie worked as an app token")
	}
	req = httptest.NewRequest(http.MethodGet, "/app/api/state", nil)
	req.AddCookie(cookie)
	rec := newRecorder()
	u.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Error("the app API took a cookie")
	}
}

func TestAppSessionEnds(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(u *uiHarness, id, token string){
		"disabled":    func(u *uiHarness, id, _ string) { u.users.SetDisabled(ctx, id, true) },
		"revoke all":  func(u *uiHarness, id, _ string) { u.sessions.RevokeAll(ctx, id) },
		"deleted":     func(u *uiHarness, id, _ string) { u.users.Delete(ctx, id) },
		"idle":        func(u *uiHarness, _, _ string) { u.db.Exec(`UPDATE sessions SET expires_at=1`) },
		"longest age": func(u *uiHarness, _, _ string) { u.db.Exec(`UPDATE sessions SET created_at=1`) },
		"logout": func(u *uiHarness, _, token string) {
			u.api(t, http.MethodPost, "/app/api/logout", token, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			u := newUIHarness(t)
			u.sessions.SetMaxAge(func() time.Duration { return 24 * time.Hour })
			id := u.addUser(t, "a@example.com", "password-one")
			token := u.appToken(t, id)
			end(u, id, token)
			if status, _ := u.api(t, http.MethodGet, "/app/api/state", token, nil); status != http.StatusUnauthorized {
				t.Errorf("still signed in: %d", status)
			}
		})
	}
}

func TestAppSessionKeepsTheAgeAndUsesItsOwnIdleTime(t *testing.T) {
	u := newUIHarness(t)
	u.sessions.SetAppTTL(func() time.Duration { return 30 * 24 * time.Hour })
	id := u.addUser(t, "a@example.com", "password-one")
	cookie := u.signIn(t, id)
	started := time.Now().Add(-48 * time.Hour).Unix()
	u.db.Exec(`UPDATE sessions SET created_at=?`, started)
	u.api(t, http.MethodPost, "/app/api/token", "", map[string]string{"code": u.appCode(t, cookie), "verifier": testVerifier})
	var created, expires int64
	u.db.QueryRow(`SELECT created_at, expires_at FROM sessions WHERE kind='app'`).Scan(&created, &expires)
	if created != started {
		t.Errorf("created_at = %d, want %d", created, started)
	}
	if left := time.Until(time.Unix(expires, 0)); left < 29*24*time.Hour {
		t.Errorf("app session ends in %v", left)
	}
}

func (u *uiHarness) pairing(t *testing.T, cookie *http.Cookie) string {
	t.Helper()
	body := u.postForm("/devices/add", nil, cookie).Body.String()
	if !strings.Contains(body, `src="data:image/png;base64,iVBOR`) {
		t.Fatal("the page has no QR code")
	}
	_, rest, ok := strings.Cut(body, `data-token="`)
	if !ok {
		t.Fatalf("no pairing on the page: %s", body)
	}
	token, _, _ := strings.Cut(rest, `"`)
	return token
}

func TestAppPairing(t *testing.T) {
	u := newUIHarness(t)
	cookie := u.signIn(t, u.addUser(t, "a@example.com", "password-one"))
	other := u.signIn(t, u.addUser(t, "b@example.com", "password-one"))
	token := u.pairing(t, cookie)

	status, claim := u.api(t, http.MethodPost, "/app/api/pair", "", map[string]string{"token": token})
	if status != http.StatusOK {
		t.Fatalf("claim: %d %v", status, claim)
	}
	if status, _ := u.api(t, http.MethodPost, "/app/api/pair", "", map[string]string{"token": token}); status != http.StatusBadRequest {
		t.Error("a second phone claimed the code")
	}
	poll := func(secret any) map[string]any {
		_, out := u.api(t, http.MethodPost, "/app/api/pair/poll", "", map[string]any{"secret": secret})
		return out
	}
	if out := poll(claim["secret"]); out["status"] != "waiting" || out["token"] != nil {
		t.Fatalf("before the answer: %v", out)
	}
	seen := u.postForm("/devices/add/status", url.Values{"token": {token}}, cookie).Body.String()
	if !strings.Contains(seen, `"number":"`+claim["number"].(string)+`"`) || !strings.Contains(seen, "GateKeeper app") {
		t.Errorf("the web page sees %s", seen)
	}
	if !strings.Contains(u.postForm("/devices/add/status", url.Values{"token": {token}}, other).Body.String(), "expired") {
		t.Error("someone else can see the pairing")
	}
	u.postForm("/devices/add/answer", url.Values{"token": {token}, "answer": {"yes"}}, other)
	if out := poll(claim["secret"]); out["status"] != "waiting" {
		t.Fatalf("someone else answered: %v", out)
	}
	u.postForm("/devices/add/answer", url.Values{"token": {token}, "answer": {"yes"}}, cookie)
	if out := poll(token); out["token"] != nil {
		t.Error("the QR code itself signed in")
	}
	if out := poll(""); out["token"] != nil {
		t.Error("an empty secret signed in")
	}
	out := poll(claim["secret"])
	if out["status"] != "approved" || out["email"] != "a@example.com" || out["token"] != nil {
		t.Fatalf("after yes: %v", out)
	}
	var before int
	u.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE kind='app'`).Scan(&before)
	if before != 0 {
		t.Error("the phone is signed in before it agreed")
	}
	_, out = u.api(t, http.MethodPost, "/app/api/pair/poll", "", map[string]any{"secret": claim["secret"], "answer": "yes"})
	if out["status"] != "approved" || out["token"] == nil {
		t.Fatalf("after the phone agreed: %v", out)
	}
	if status, _ := u.api(t, http.MethodGet, "/app/api/state", out["token"].(string), nil); status != http.StatusOK {
		t.Errorf("the phone's token: %d", status)
	}
	if out := poll(claim["secret"]); out["status"] != "refused" {
		t.Errorf("used twice: %v", out)
	}
}

func TestAppPairingRefused(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	cookie := u.signIn(t, id)
	claim := func() (string, any) {
		token := u.pairing(t, cookie)
		_, out := u.api(t, http.MethodPost, "/app/api/pair", "", map[string]string{"token": token})
		return token, out["secret"]
	}
	refused := func(secret any) bool {
		_, out := u.api(t, http.MethodPost, "/app/api/pair/poll", "", map[string]any{"secret": secret})
		return out["status"] == "refused"
	}
	token, secret := claim()
	u.postForm("/devices/add/answer", url.Values{"token": {token}, "answer": {"no"}}, cookie)
	if !refused(secret) {
		t.Error("No let the phone in")
	}
	token, secret = claim()
	u.postForm("/devices/add/answer", url.Values{"token": {token}, "answer": {"yes"}}, cookie)
	u.sessions.RevokeAll(context.Background(), id)
	if !refused(secret) {
		t.Error("a pairing outlived its session")
	}
	unscanned := u.pairing(t, u.signIn(t, id))
	u.postForm("/devices/add/answer", url.Values{"token": {unscanned}, "answer": {"yes"}}, cookie)
	if _, out := u.api(t, http.MethodPost, "/app/api/pair/poll", "", map[string]string{"secret": ""}); out["token"] != nil {
		t.Error("an unscanned pairing signed in")
	}
}

func TestAppOpen(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	status, out := u.api(t, http.MethodPost, "/app/api/open", token, map[string]string{"kind": "passkey"})
	if status != http.StatusOK {
		t.Fatalf("open: %d %v", status, out)
	}
	link, _ := url.Parse(out["url"].(string))
	if rec := u.get(link.RequestURI()); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "a@example.com") || len(rec.Result().Cookies()) > 1 {
		t.Fatalf("a new browser was not asked: %d", rec.Code)
	}
	evil := link.Query()
	evil.Set("to", "https://evil.example.com")
	if rec := u.get("/app/open?"+evil.Encode(), u.signIn(t, id)); location(rec) != "" {
		t.Errorf("another target was followed: %q", location(rec))
	}
	if loc := location(u.get(link.RequestURI(), u.signIn(t, id))); loc != "/register/passkey" {
		t.Errorf("signed in already: %q", loc)
	}
	_, out = u.api(t, http.MethodPost, "/app/api/open", token, map[string]string{"kind": "passkey"})
	link, _ = url.Parse(out["url"].(string))
	form := link.Query()
	form.Set("csrf_token", "wrong")
	if rec := u.postForm("/app/open", form); rec.Code != http.StatusForbidden {
		t.Errorf("without CSRF: %d", rec.Code)
	}
	form.Del("csrf_token")
	rec := u.postForm("/app/open", form)
	if location(rec) != "/register/passkey" {
		t.Fatalf("after yes: %d %q", rec.Code, location(rec))
	}
	if rec := u.postForm("/app/open", link.Query()); location(rec) != "" {
		t.Error("the link worked twice")
	}
	for _, bad := range []map[string]string{{"kind": "app", "id": "fa:none"}, {"kind": "connect", "id": "github"}, {"kind": "url", "id": "https://evil.example.com"}} {
		if status, _ := u.api(t, http.MethodPost, "/app/api/open", token, bad); status != http.StatusNotFound {
			t.Errorf("%v: %d", bad, status)
		}
	}
}

func TestAppQRApprove(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	qr, err := queries.NewQRTokenStore(u.db).Create(context.Background(), "", "/", "binding", "Chrome · Windows", "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if status, out := u.api(t, http.MethodPost, "/app/api/qr", token, map[string]string{"token": qr}); status != http.StatusOK || out["device"] != "Chrome · Windows" || out["ip"] != "203.0.113.9" {
		t.Fatalf("check: %d %v", status, out)
	}
	if status, _ := u.api(t, http.MethodPost, "/app/api/qr/approve", "", map[string]string{"token": qr}); status != http.StatusUnauthorized {
		t.Fatalf("signed out approve: %d", status)
	}
	if status, _ := u.api(t, http.MethodPost, "/app/api/qr/approve", token, map[string]string{"token": qr}); status != http.StatusOK {
		t.Fatalf("approve: %d", status)
	}
	if status, _ := u.api(t, http.MethodPost, "/app/api/qr/approve", token, map[string]string{"token": qr}); status != http.StatusNotFound {
		t.Fatalf("approve twice: %d", status)
	}
}

func TestAppForcedPasswordChange(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	u.db.Exec(`UPDATE users SET force_password_change=1 WHERE id=?`, id)
	status, out := u.api(t, http.MethodGet, "/app/api/state", token, nil)
	if status != http.StatusOK || out["must_change_password"] != true || out["apps"] != nil {
		t.Fatalf("state: %d %v", status, out)
	}
	if status, _ := u.api(t, http.MethodPost, "/app/api/open", token, map[string]string{"kind": "passkey"}); status != http.StatusForbidden {
		t.Errorf("open: %d", status)
	}
	change := func(old, pass string) int {
		status, _ := u.api(t, http.MethodPost, "/app/api/password", token, map[string]string{"current": old, "new": pass})
		return status
	}
	if change("wrong", "a-much-longer-password") != http.StatusUnprocessableEntity || change("password-one", "short") != http.StatusUnprocessableEntity {
		t.Error("a bad change was accepted")
	}
	other := u.signIn(t, id)
	if change("password-one", "a-much-longer-password") != http.StatusOK {
		t.Fatal("the change was refused")
	}
	if status, _ := u.api(t, http.MethodGet, "/app/api/state", token, nil); status != http.StatusOK {
		t.Error("the app was signed out by its own change")
	}
	if rec := u.get("/security", other); rec.Code == http.StatusOK {
		t.Error("the other session survived")
	}
}

func TestAppPasswordGuessingIsLimited(t *testing.T) {
	u := newUIHarness(t)
	id := u.addUser(t, "a@example.com", "password-one")
	token := u.appToken(t, id)
	for range 5 * loginMaxFails {
		u.h.passLimiter.take(id, 5*loginMaxFails)
	}
	_, out := u.api(t, http.MethodPost, "/app/api/password", token, map[string]string{"current": "password-one", "new": "a-much-longer-password"})
	if out["error"] != "Too many attempts. Try again later." {
		t.Errorf("answered %v", out)
	}
}

func TestAppAuthenticator(t *testing.T) {
	u := newUIHarness(t)
	token := u.appToken(t, u.addUser(t, "a@example.com", "password-one"))
	_, begin := u.api(t, http.MethodPost, "/app/api/totp/begin", token, nil)
	secret, _ := begin["secret"].(string)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	status, out := u.api(t, http.MethodPost, "/app/api/totp/confirm", token, map[string]string{"secret": secret, "code": code})
	if status != http.StatusOK || len(out["codes"].([]any)) != recoveryCodes {
		t.Fatalf("confirm: %d %v", status, out)
	}
	for _, path := range []string{"/app/api/totp/begin", "/app/api/totp/confirm"} {
		if status, _ := u.api(t, http.MethodPost, path, token, map[string]string{}); status != http.StatusConflict {
			t.Errorf("%s replaced the authenticator: %d", path, status)
		}
	}
	for _, path := range []string{"/app/api/totp/codes", "/app/api/totp/remove"} {
		if status, _ := u.api(t, http.MethodPost, path, token, map[string]string{"code": "000000"}); status != http.StatusUnprocessableEntity {
			t.Errorf("%s with a wrong code: %d", path, status)
		}
	}
}

func TestAppCannotTouchOtherPeople(t *testing.T) {
	u := newUIHarness(t)
	token := u.appToken(t, u.addUser(t, "a@example.com", "password-one"))
	victim := u.addUser(t, "b@example.com", "password-one")
	cookie := u.signIn(t, victim)
	social := queries.NewSocialStore(u.db)
	social.Create(context.Background(), victim, "github", "1", "b@example.com")
	linked, _ := social.ListByUser(context.Background(), victim)
	u.db.Exec(`INSERT INTO passkeys (id, user_id, name, credential_id, credential_data, created_at) VALUES ('pk', ?, 'x', 'c', '{}', 1)`, victim)
	for _, path := range []string{"/app/api/sessions/" + auth.HashToken(cookie.Value), "/app/api/accounts/" + linked[0].ID, "/app/api/passkeys/pk"} {
		u.api(t, http.MethodDelete, path, token, nil)
	}
	var passkeys int
	u.db.QueryRow(`SELECT COUNT(*) FROM passkeys WHERE id='pk'`).Scan(&passkeys)
	after, _ := social.ListByUser(context.Background(), victim)
	if u.get("/security", cookie).Code != http.StatusOK || len(after) != 1 || passkeys != 1 {
		t.Error("another person's things were removed")
	}
}

func TestAppAPIRefusesWithoutAToken(t *testing.T) {
	u := newUIHarness(t)
	for _, path := range []string{"password", "logout", "name", "avatar", "ask", "open", "qr", "qr/approve", "totp/begin", "totp/confirm", "totp/codes", "totp/remove", "sessions/others"} {
		if status, _ := u.api(t, http.MethodPost, "/app/api/"+path, "", map[string]string{}); status != http.StatusUnauthorized {
			t.Errorf("%s: %d", path, status)
		}
	}
	for _, path := range []string{"passkeys/1", "sessions/1", "accounts/1"} {
		if status, _ := u.api(t, http.MethodDelete, "/app/api/"+path, "", nil); status != http.StatusUnauthorized {
			t.Errorf("%s: %d", path, status)
		}
	}
	if status, out := u.api(t, http.MethodGet, "/app/info", "", nil); status != http.StatusOK || out["app"] != "gatekeeper" {
		t.Errorf("info: %d %v", status, out)
	}
}

func TestAppTokenAttemptsAreLimited(t *testing.T) {
	u := newUIHarness(t)
	var status int
	for range loginMaxFails + 1 {
		status, _ = u.api(t, http.MethodPost, "/app/api/token", "", map[string]string{"code": "x", "verifier": "y"})
	}
	if status != http.StatusTooManyRequests {
		t.Errorf("after many wrong codes: %d", status)
	}
}

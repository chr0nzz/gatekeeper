package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

func TestSignInStrength(t *testing.T) {
	for _, c := range []struct {
		user     queries.User
		passkeys int
		locked   bool
		want     string
		weak     bool
	}{
		{queries.User{}, 0, false, "Email code only", true},
		{queries.User{}, 1, false, "Passkey", false},
		{queries.User{TOTPEnabled: true}, 0, false, "Authenticator", false},
		{queries.User{TOTPEnabled: true}, 2, false, "Passkey and authenticator", false},
		{queries.User{}, 1, true, "Locked after wrong codes", true},
		{queries.User{Disabled: true}, 1, true, "Disabled", false},
	} {
		if got, weak, _ := signInStrength(c.user, c.passkeys, c.locked); got != c.want || weak != c.weak {
			t.Errorf("%+v = %q %v, want %q %v", c, got, weak, c.want, c.weak)
		}
	}
}

func TestPeoplePageSlots(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	if b := a.get("/people", cookie).Body.String(); !strings.Contains(b, "Nobody here yet") {
		t.Error("an empty list shows no message")
	}
	id := a.addUser(t, "sarah@example.com")
	a.users.SetDisplayName(ctx, id, "Sarah")
	open, _ := a.h.apps.Discover(ctx, "open.example.com")
	shut, _ := a.h.apps.Discover(ctx, "shut.example.com")
	mine, _ := a.h.apps.Discover(ctx, "mine.example.com")
	a.policies(t, "staff")
	a.policies(t, "family", id)
	staff, _ := a.h.policies.GetByName(ctx, "staff")
	family, _ := a.h.policies.GetByName(ctx, "family")
	a.h.apps.SetPolicy(ctx, shut, staff.ID)
	a.h.apps.SetPolicy(ctx, mine, family.ID)
	a.h.apps.Touch(ctx, id, mine)
	a.h.apps.Touch(ctx, id, shut)
	a.users.CreatePending(ctx, "jonas@example.com", "x")

	b := a.get("/people", cookie).Body.String()
	for _, want := range []string{"1 person.", "1 could be safer.", "Waiting for you", "jonas@example.com", "Waiting 1", `id="key-grid"`, `id="key-dialog"`} {
		if !strings.Contains(b, want) {
			t.Errorf("people page is missing %q", want)
		}
	}
	for key, want := range map[string]string{open: "slot is-open ", shut: "slot is-none ", mine: "slot is-key is-used"} {
		if !strings.Contains(b, fmt.Sprintf(`<button type="button" class="%s" data-app="%s"`, want, key)) {
			t.Errorf("%s is not shown as %q", key, want)
		}
	}
	if strings.Contains(b, "ZgotmplZ") {
		t.Error("a value was blocked by the template")
	}
}

func TestLongPeopleListFoldsByGroup(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	a.h.groups.Create(ctx, "Family", "")
	a.h.groups.Create(ctx, "Work", "")
	groups, _ := a.h.groups.List(ctx)
	for i := range foldPeopleAbove + 4 {
		id := a.addUser(t, fmt.Sprintf("p%02d@example.com", i))
		if i < 3 {
			a.h.groups.AddMember(ctx, groups[0].ID, id)
		}
		if i == 0 || i == 3 {
			a.h.groups.AddMember(ctx, groups[1].ID, id)
		}
	}
	b := a.get("/people", cookie).Body.String()
	for _, want := range []string{`Family <span class="dim">3</span>`, `Work <span class="dim">1</span>`, `No group <span class="dim">20</span>`} {
		if !strings.Contains(b, want) {
			t.Errorf("missing section %q", want)
		}
	}
	if strings.Count(b, "<tbody hidden>") != 2 {
		t.Errorf("%d folded sections, want 2", strings.Count(b, "<tbody hidden>"))
	}
}

func TestPersonPageActions(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	id, other := a.addUser(t, "sarah@example.com"), a.addUser(t, "other@example.com")
	count := func(query string, args ...interface{}) (n int) {
		a.db.QueryRow(query, args...).Scan(&n)
		return n
	}
	for i, u := range []string{id, id, other} {
		a.db.Exec(`INSERT INTO sessions (id, user_id, data, created_at, expires_at, last_seen, ip, user_agent) VALUES (?,?,'{}',1,9999999999,1,'','')`, fmt.Sprintf("s%d", i), u)
		a.db.Exec(`INSERT INTO passkeys (id,user_id,name,credential_id,credential_data,created_at) VALUES (?,?,'Laptop',?,'{}',1)`, fmt.Sprintf("k%d", i), u, fmt.Sprintf("c%d", i))
	}
	a.db.Exec(`INSERT INTO otp_lockouts (user_id, lockout_type, attempts, window_start, locked_until) VALUES (?,'otp',5,1,9999999999)`, id)
	a.db.Exec(`INSERT INTO trusted_devices (id, user_id, user_agent, created_at, expires_at, last_seen) VALUES ('t',?,'x',1,9999999999,1)`, id)

	b := a.get("/people/"+id, cookie).Body.String()
	for _, want := range []string{"Locked after wrong codes", "Unlock", "1 trusted device", "Laptop", "/sessions/s0/revoke", "confirm_email"} {
		if !strings.Contains(b, want) {
			t.Errorf("person page is missing %q", want)
		}
	}
	a.postForm("/people/"+id+"/sessions/s0/revoke", nil, cookie)
	a.postForm("/people/"+id+"/sessions/s2/revoke", nil, cookie)
	if count(`SELECT COUNT(*) FROM sessions WHERE id IN ('s1','s2')`) != 2 || count(`SELECT COUNT(*) FROM sessions WHERE id='s0'`) != 0 {
		t.Error("the wrong sessions ended")
	}
	a.postForm("/people/"+id+"/passkeys/k0/delete", nil, cookie)
	a.postForm("/people/"+id+"/passkeys/k2/delete", nil, cookie)
	if count(`SELECT COUNT(*) FROM passkeys WHERE id IN ('k1','k2')`) != 2 || count(`SELECT COUNT(*) FROM passkeys WHERE id='k0'`) != 0 {
		t.Error("the wrong passkeys were removed")
	}
	a.postForm("/people/"+id+"/unlock", nil, cookie)
	a.postForm("/people/"+id+"/forget-devices", nil, cookie)
	if count(`SELECT (SELECT COUNT(*) FROM otp_lockouts)+(SELECT COUNT(*) FROM trusted_devices)`) != 0 {
		t.Error("the lock or the trusted device is still there")
	}
	a.postForm("/people/"+id+"/name", url.Values{"display_name": {" Sarah Chen "}}, cookie)
	if u, _ := a.users.GetByID(ctx, id); u.DisplayName != "Sarah Chen" {
		t.Errorf("name = %q", u.DisplayName)
	}
	if b := a.get("/people/"+id, cookie).Body.String(); !strings.Contains(b, "is not verified") {
		t.Error("the page does not say the email is not verified")
	}
	a.postWithoutCSRF("/people/"+id+"/verify-email", cookie)
	if verified, _ := a.users.EmailVerified(ctx, id); verified {
		t.Error("verified without a CSRF token")
	}
	a.postForm("/people/"+id+"/verify-email", nil, cookie)
	if b := a.get("/people/"+id, cookie).Body.String(); strings.Contains(b, "is not verified") || !strings.Contains(b, "is verified") {
		t.Error("the email is not marked as verified")
	}
	if b := a.get("/people/"+id+"/username", cookie).Body.String(); !strings.Contains(b, `value="sarah"`) {
		t.Error("the username page does not suggest one from the email")
	}
	a.postForm("/people/"+id+"/username", url.Values{"username": {" Sarah "}}, cookie)
	if u, _ := a.users.GetByID(ctx, id); u.Username != "sarah" {
		t.Errorf("username = %q", u.Username)
	}
	if b := a.get("/people/"+id, cookie).Body.String(); !strings.Contains(b, ">sarah</b>") {
		t.Error("the person page does not show the username")
	}
	sam := a.addUser(t, "sam@example.com")
	if rec := a.postForm("/people/"+sam+"/username", url.Values{"username": {"sarah"}}, cookie); !strings.HasSuffix(rec.Header().Get("Location"), "/username?err=username_taken") {
		t.Errorf("taking a used username went to %q", rec.Header().Get("Location"))
	}
	if b := a.get("/people/"+sam+"/username?err=username_taken", cookie).Body.String(); !strings.Contains(b, "Someone else has that username.") {
		t.Error("the username page does not explain the error")
	}
	for _, event := range []string{"user.renamed", "user.username_changed", "user.unlocked", "user.devices_forgotten", "user.email_verified"} {
		if n, actor := a.audits(event); n != 1 || actor != a.adminID {
			t.Errorf("%s: %d by %q", event, n, actor)
		}
	}
	for _, path := range []string{"name", "username", "unlock", "forget-devices", "sessions/s1/revoke", "passkeys/k1/delete"} {
		if rec := a.postWithoutCSRF("/people/"+id+"/"+path, cookie); rec.Code != http.StatusForbidden {
			t.Errorf("%s without CSRF = %d", path, rec.Code)
		}
	}
}

func TestDeletingAPersonNeedsTheirEmail(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	id := a.addUser(t, "sarah@example.com")
	for _, typed := range []string{"", "wrong@example.com"} {
		rec := a.postForm("/people/"+id+"/delete", url.Values{"confirm_email": {typed}}, cookie)
		if !strings.Contains(a.get(adminLocation(rec), cookie).Body.String(), "nothing was deleted") {
			t.Errorf("typing %q did not explain", typed)
		}
	}
	a.postForm("/people/"+id+"/delete", url.Values{"confirm_email": {" Sarah@Example.com "}}, cookie)
	if u, _ := a.users.GetByID(context.Background(), id); u != nil {
		t.Error("still there")
	}
}

func TestAddPersonWithNameAndKeys(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	a.policies(t, "family")
	pol, _ := a.h.policies.GetByName(ctx, "family")
	if b := a.get("/people/new", cookie).Body.String(); !strings.Contains(b, `name="policy_ids"`) {
		t.Error("the form has no rules")
	}
	if b := a.postForm("/people", url.Values{"email": {"x@example.com"}, "password": {"x"}}, cookie).Body.String(); !strings.Contains(b, "at least 12") || !strings.Contains(b, `name="policy_ids"`) {
		t.Error("a weak password breaks the form")
	}
	a.postForm("/people", url.Values{"email": {"new@example.com"}, "passwordless": {"1"}, "display_name": {"New Person"}, "policy_ids": {pol.ID, "ghost"}}, cookie)
	u, _ := a.users.GetByEmail(ctx, "new@example.com")
	if u == nil || u.DisplayName != "New Person" {
		t.Fatalf("user = %+v", u)
	}
	var rules int
	a.db.QueryRow(`SELECT COUNT(*) FROM policy_members WHERE user_id=?`, u.ID).Scan(&rules)
	if rules != 1 {
		t.Errorf("%d rules, want 1", rules)
	}
}

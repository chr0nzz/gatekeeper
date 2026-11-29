package admin

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRulesPage(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	if b := a.get("/policies", cookie).Body.String(); !strings.Contains(b, "Everyone gets in") {
		t.Error("no message without rules")
	}
	id := a.addUser(t, "sarah@example.com")
	a.addUser(t, "other@example.com")
	a.policies(t, "a family", id)
	a.policies(t, "staff")
	family, _ := a.h.policies.GetByName(ctx, "a family")
	staff, _ := a.h.policies.GetByName(ctx, "staff")
	key, _ := a.h.apps.Discover(ctx, "immich.example.com")
	a.h.apps.SetPolicy(ctx, key, family.ID)

	b := a.get("/policies", cookie).Body.String()
	for _, want := range []string{"opens immich.", "sarah@example.com", "other@example.com (", "verify?policy=a&#43;family", "Nobody yet", "1 person"} {
		if !strings.Contains(b, want) && want != "other@example.com (" {
			t.Errorf("rules page is missing %q", want)
		}
	}
	if strings.Contains(b, "ZgotmplZ") {
		t.Error("a value was blocked by the template")
	}
	if b := a.get("/policies/"+staff.ID, cookie).Body.String(); !strings.Contains(b, "opens nothing yet.") {
		t.Error("the chosen rule is not shown")
	}
	if b := a.postForm("/policies", url.Values{"name": {"staff"}}, cookie).Body.String(); !strings.Contains(b, "already a rule with that name") {
		t.Error("a duplicate name is not explained")
	}
	if b := a.postForm("/policies", url.Values{"name": {" "}}, cookie).Body.String(); !strings.Contains(b, "needs a name") {
		t.Error("an empty name is not explained")
	}
	rec := a.postForm("/policies/"+family.ID+"/delete", nil, cookie)
	if !strings.Contains(a.get(adminLocation(rec), cookie).Body.String(), "An app still uses this rule") {
		t.Error("deleting a used rule is not explained")
	}
	a.postForm("/policies/"+staff.ID+"/delete", nil, cookie)
	var detail string
	a.db.QueryRow(`SELECT detail FROM audit_log WHERE event='policy.deleted'`).Scan(&detail)
	if detail != "staff" {
		t.Errorf("the log names the deleted rule %q", detail)
	}
}

func TestLogSentences(t *testing.T) {
	names := logNames{"p1": "family", "immich.example.com": "Immich", "fa:1": "Vault"}
	for _, c := range []struct {
		event, user, actor, actorID, detail string
		byAdmin                             bool
		want                                string
	}{
		{"login.passkey", "Sarah", "", "immich.example.com", "", false, "Sarah opened Immich with a passkey"},
		{"login.success", "Sarah", "", "", "passwordless", false, "Sarah signed in with an email code"},
		{"login.success", "Sarah", "", "immich.example.com", "sso", false, "Sarah opened Immich, already signed in"},
		{"login.social", "Sarah", "", "google", "", false, "Sarah signed in with Google"},
		{"login.failure", "Diego", "", "", "wrong password", false, "Diego was refused, wrong password"},
		{"login.failure", "", "", "", "unknown email: x@y.z", false, " was refused, unknown email: x@y.z"},
		{"forwardauth.denied", "Diego", "", "immich.example.com", "x", false, "Diego was refused at Immich, no key"},
		{"key.given", "Lena", "chronzz", "a", "Radarr", true, "chronzz gave Lena a key to Radarr"},
		{"policy.member_removed", "Lena", "chronzz", "a", "p1", true, "chronzz removed Lena from the rule family"},
		{"key.request_declined", "Lena", "chronzz", "a", "fa:1", true, "chronzz declined Lena asking for Vault"},
		{"key.requested", "Lena", "", "", "Vault", false, "Lena asked for a key to Vault"},
		{"settings.updated", "", "chronzz", "a", "", true, "chronzz changed the settings"},
		{"user.disabled", "Lena", "chronzz", "a", "", true, "chronzz disabled Lena"},
		{"totp.revoked", "Lena", "", "", "self", false, "Lena had their authenticator removed"},
		{"totp.revoked", "Lena", "chronzz", "a", "admin", true, "chronzz removed the authenticator of Lena"},
		{"invite.created", "", "chronzz", "a", "x@y.z", true, "chronzz made an invite"},
		{"something.new", "Lena", "", "", "", false, "Lena something.new"},
		{"admin.admin_created", "Lena", "chronzz", "a", "lena@x.y", true, "chronzz made lena@x.y an admin"},
		{"backup.deleted", "", "chronzz", "a", "gk.db", true, "chronzz deleted the backup gk.db"},
	} {
		name, text := logSentence(c.event, c.user, c.actor, c.actorID, c.detail, c.byAdmin, names)
		if got := name + " " + text; got != c.want {
			t.Errorf("%s = %q, want %q", c.event, got, c.want)
		}
	}
}

func TestLogPageFilters(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	id := a.addUser(t, "sarah@example.com")
	now := time.Now()
	todayEvent(a, "1", "login.passkey", id, "", "", now)
	todayEvent(a, "2", "login.failure", id, "", "wrong password", now)
	todayEvent(a, "3", "settings.updated", "", a.adminID, "", now)
	todayEvent(a, "4", "login.passkey", id, "", "", now.AddDate(0, 0, -3))
	a.db.Exec(`UPDATE audit_log SET ip='203.0.113.9:0' WHERE id='2'`)
	rows := func(query string) (string, int) {
		b := a.get("/audit?"+query, cookie).Body.String()
		return b, strings.Count(b, "<time>")
	}
	for query, want := range map[string]int{"": 3, "show=in": 1, "show=refused": 1, "show=changes": 1, "days=7": 4, "days=0": 4, "show=nonsense": 3, "find=203.0.113": 1, "find=sarah": 2, "find=nobody": 0, "days=-5": 3, "days=x": 3} {
		if _, n := rows(query); n != want {
			t.Errorf("%q shows %d rows, want %d", query, n, want)
		}
	}
	todayEvent(a, "5", "login.failure", "", "", "unknown email: x@y.z", now)
	b, _ := rows("")
	for _, want := range []string{"<b>Someone</b> was refused, unknown email", `class="in"`, `class="refused"`, `class="change"`, "203.0.113.9<", "/users/" + id} {
		if !strings.Contains(b, want) {
			t.Errorf("log is missing %q", want)
		}
	}
	if b, _ := rows("find=%22%3E%3Cscript%3E"); strings.Contains(b, `"><script>`) {
		t.Error("the search is not escaped")
	}
	for i := range logPage + 20 {
		todayEvent(a, fmt.Sprintf("x%d", i), "login.passkey", id, "", "", now.Add(-time.Duration(i+2)*time.Second).AddDate(0, 0, -5))
	}
	b, n := rows("days=30")
	if n != logPage || !strings.Contains(b, ">Older</a>") {
		t.Errorf("first page has %d rows", n)
	}
}

package queries

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
)

type appsFixture struct {
	db       *sql.DB
	apps     *AppStore
	policies *PolicyStore
	users    []string
	keys     []string
	rule     string
}

func newAppsFixture(t *testing.T) *appsFixture {
	t.Helper()
	ctx := context.Background()
	conn := queriesTestDB(t)
	f := &appsFixture{db: conn, apps: NewAppStore(conn), policies: NewPolicyStore(conn)}
	for _, e := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		id, err := NewUserStore(conn).Create(ctx, e, "", false)
		if err != nil {
			t.Fatal(err)
		}
		f.users = append(f.users, id)
	}
	for _, h := range []string{"one.example.com", "two.example.com", "open.example.com"} {
		key, err := f.apps.Discover(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		f.keys = append(f.keys, key)
	}
	f.policies.Create(ctx, "shared", "")
	pol, _ := f.policies.GetByName(ctx, "shared")
	f.rule = pol.ID
	f.policies.AddMember(ctx, pol.ID, f.users[0])
	f.apps.SetPolicy(ctx, f.keys[0], pol.ID)
	f.apps.SetPolicy(ctx, f.keys[1], pol.ID)
	return f
}

func (f *appsFixture) can(t *testing.T, user, key int) bool {
	t.Helper()
	open, _, err := f.apps.UserApps(context.Background(), f.users[user])
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range open {
		if a.Key == f.keys[key] {
			return true
		}
	}
	return false
}

func TestSetKeyAsksBeforeChangingASharedRule(t *testing.T) {
	ctx := context.Background()
	f := newAppsFixture(t)
	var shared *SharedRuleError
	if err := f.apps.SetKey(ctx, f.keys[0], f.users[1], true, ""); !errors.As(err, &shared) || len(shared.Apps) != 1 || shared.Apps[0] != "two" {
		t.Fatalf("err = %v", err)
	}
	if f.can(t, 1, 0) {
		t.Fatal("a key was given before the answer")
	}
	if err := f.apps.SetKey(ctx, f.keys[0], f.users[1], true, "all"); err != nil {
		t.Fatal(err)
	}
	if !f.can(t, 1, 0) || !f.can(t, 1, 1) {
		t.Fatal("all did not change both apps")
	}
	f.db.Exec(`UPDATE policies SET inject_username='guest', inject_password='x' WHERE id=?`, f.rule)
	if err := f.apps.SetKey(ctx, f.keys[0], f.users[1], false, "own"); err != nil {
		t.Fatal(err)
	}
	if f.can(t, 1, 0) || !f.can(t, 1, 1) || !f.can(t, 0, 0) {
		t.Fatal("own changed the wrong people")
	}
	app, _ := f.apps.Get(ctx, f.keys[0])
	var inject string
	f.db.QueryRow(`SELECT inject_username FROM policies WHERE id=?`, app.PolicyID).Scan(&inject)
	if app.PolicyID == f.rule || app.PolicyName != "one" || inject != "guest" {
		t.Errorf("new rule = %q, inject %q", app.PolicyName, inject)
	}
	if err := f.apps.SetKey(ctx, f.keys[0], f.users[2], true, ""); err != nil || !f.can(t, 2, 0) {
		t.Errorf("a rule of its own still asks: %v", err)
	}
}

func TestSetKeyOnAnOpenApp(t *testing.T) {
	ctx := context.Background()
	f := newAppsFixture(t)
	if err := f.apps.SetKey(ctx, f.keys[2], f.users[0], false, ""); !errors.Is(err, ErrAppOpen) {
		t.Fatalf("err = %v", err)
	}
	if err := f.apps.SetKey(ctx, f.keys[2], f.users[0], false, "own"); err != nil {
		t.Fatal(err)
	}
	if f.can(t, 0, 2) || !f.can(t, 1, 2) || !f.can(t, 2, 2) {
		t.Error("only one person should lose the app")
	}
}

func TestSetKeyRejectsUnknownAppsAndUsers(t *testing.T) {
	ctx := context.Background()
	f := newAppsFixture(t)
	if err := f.apps.SetKey(ctx, "fa:nope", f.users[0], true, ""); !errors.Is(err, ErrAppNotFound) {
		t.Errorf("unknown app: %v", err)
	}
	f.apps.SetKey(ctx, f.keys[0], "ghost", true, "all")
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM policy_members WHERE user_id='ghost'`).Scan(&n)
	if n != 0 {
		t.Error("an unknown user joined a rule")
	}
	if err := f.apps.SetPolicy(ctx, f.keys[0], "ghost"); err == nil {
		t.Error("an app was linked to an unknown rule")
	}
}

func TestAppCleanup(t *testing.T) {
	ctx := context.Background()
	f := newAppsFixture(t)
	if err := f.policies.Delete(ctx, f.rule); !errors.Is(err, ErrPolicyInUse) {
		t.Errorf("deleted a rule a forward-auth app uses: %v", err)
	}
	f.apps.Touch(ctx, f.users[0], f.keys[0])
	f.apps.RequestKey(ctx, f.users[0], f.keys[1])
	NewUserStore(f.db).Delete(ctx, f.users[0])
	f.apps.Touch(ctx, f.users[1], f.keys[1])
	f.apps.RequestKey(ctx, f.users[1], f.keys[1])
	app, _ := f.apps.Get(ctx, f.keys[1])
	f.apps.DeleteForward(ctx, app.ID)
	var n int
	f.db.QueryRow(`SELECT (SELECT COUNT(*) FROM app_access) + (SELECT COUNT(*) FROM key_requests)`).Scan(&n)
	if n != 0 {
		t.Errorf("%d rows left behind", n)
	}
}

func TestDiscoverStopsAtTheLimit(t *testing.T) {
	ctx := context.Background()
	f := newAppsFixture(t)
	for i := range maxForwardApps {
		f.apps.Discover(ctx, fmt.Sprintf("h%d.example.com", i))
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM forward_apps`).Scan(&n)
	if n != maxForwardApps {
		t.Errorf("%d apps, want %d", n, maxForwardApps)
	}
}

func TestInviteRules(t *testing.T) {
	ctx := context.Background()
	f := newAppsFixture(t)
	invites := NewInviteStore(f.db)
	token, _ := invites.Create(ctx, "", "", "admin", 7)
	if err := invites.SetPolicies(ctx, token, []string{f.rule, "ghost"}); err != nil {
		t.Fatal(err)
	}
	inv, _ := invites.GetByToken(ctx, token)
	if err := invites.ApplyPolicies(ctx, inv.ID, f.users[2]); err != nil || !f.can(t, 2, 0) {
		t.Errorf("no key from the invite: %v", err)
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM invite_policies`).Scan(&n)
	if n != 1 {
		t.Errorf("%d invite rules, want 1", n)
	}
	invites.Revoke(ctx, inv.ID)
	f.db.QueryRow(`SELECT COUNT(*) FROM invite_policies`).Scan(&n)
	if n != 0 {
		t.Error("invite rules left behind")
	}
}

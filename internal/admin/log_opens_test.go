package admin

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLogShowsOpenedApps(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	id := a.addUser(t, "sarah@example.com")
	a.users.SetDisplayName(ctx, id, "Sarah Chen")
	key, _ := a.h.apps.Discover(ctx, "sonarr.example.com")
	a.h.apps.Update(ctx, key, "Sonarr", false)
	page := func(query string) string { return a.get("/audit?"+query, cookie).Body.String() }
	const line = "opened Sonarr, already signed in"

	if strings.Contains(page(""), line) {
		t.Fatal("nobody opened it yet")
	}
	a.h.apps.Touch(ctx, id, key)
	for query, want := range map[string]int{"": 1, "show=in": 1, "show=refused": 0, "show=changes": 0, "find=Sarah": 1, "find=" + url.QueryEscape("sonarr.example"): 1, "find=Sonarr": 1, "find=nobody": 0, "days=7": 1, "days=0": 1, "before=1": 0} {
		if got := strings.Count(page(query), line); got != want {
			t.Errorf("%q shows it %d times, want %d", query, got, want)
		}
	}
	now := time.Now()
	hour := now.Unix() / 3600 * 3600
	a.db.Exec(`DELETE FROM app_opens`)
	for _, at := range []int64{hour - 7200, hour - 7200 + 1000, hour - 3600} {
		a.db.Exec(`INSERT INTO app_opens (user_id, app_key, slot, at) VALUES (?,?,?,?)`, id, key, at/900, at)
	}
	if got := strings.Count(page("days=0"), line); got != 2 {
		t.Errorf("two hours show %d lines", got)
	}
	todayEvent(a, "s", "login.passkey", id, "sonarr.example.com", "", time.Unix(hour-3600+60, 0))
	if got := strings.Count(page("days=0"), line); got != 1 {
		t.Errorf("a sign-in to the app did not replace its open, %d lines", got)
	}
	if !strings.Contains(page(""), "data-live") || strings.Contains(page("before=99"), "data-live") {
		t.Error("only the newest page refreshes itself")
	}
}

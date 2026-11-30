package admin

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDialPointWalksTheWholeRing(t *testing.T) {
	total := dialPerimeter()
	corners := map[float64][2]float64{0: {0, -230}, 0.25: {230, 0}, 0.5: {0, 230}, 0.75: {-230, 0}}
	for part, want := range corners {
		x, y := dialPoint(total*part, 0)
		if math.Abs(x-want[0]) > 0.01 || math.Abs(y-want[1]) > 0.01 {
			t.Errorf("at %v = %.2f,%.2f want %v", part, x, y, want)
		}
	}
	px, py := dialPoint(0, 0)
	for d := 1.0; d <= total; d++ {
		x, y := dialPoint(d, 0)
		if step := math.Hypot(x-px, y-py); step > 1.01 || step < 0.9 {
			t.Fatalf("jump of %.2f at %v", step, d)
		}
		px, py = x, y
	}
}

func TestBuildDial(t *testing.T) {
	at := func(hour int) time.Time { return time.Date(2026, 11, 28, hour, 5, 0, 0, time.Local) }
	dial := buildDial([]dayEntry{{At: at(10)}, {At: at(10)}, {At: at(10), Refused: true}, {At: at(15), Refused: true}}, -1)
	if len(dial) != 24 || dial[10].Class != "on" || dial[15].Class != "bad" || dial[0].Class != "" {
		t.Fatalf("classes: %q %q %q", dial[10].Class, dial[15].Class, dial[0].Class)
	}
	if dial[10].DotX == "" || dial[15].DotX == "" || dial[11].DotX != "" {
		t.Error("wrong refusal dots")
	}
	if dial[10].Title != "10:00 to 11:00, 2 sign-ins, 1 refused" {
		t.Errorf("title = %q", dial[10].Title)
	}
	if h := dial[10]; h.Label != "10:00 to 11:00" || h.In != 2 || h.Out != 1 || len(h.Rows) != 3 || !h.Rows[0].Refused || h.More != 0 {
		t.Errorf("hour = %+v", h)
	}
	if h := buildDial([]dayEntry{{At: at(3)}, {At: at(3)}, {At: at(3)}, {At: at(3)}, {At: at(3)}, {At: at(3)}}, -1)[3]; len(h.Rows) != 4 || h.More != 2 {
		t.Errorf("busy hour shows %d rows and %d more", len(h.Rows), h.More)
	}
	if off, _ := strconv.ParseFloat(dial[0].Offset, 64); off <= 0 {
		t.Error("the midnight dash is not centred on the top")
	}
	if buildDial(nil, 16)[16].Class != "bad" {
		t.Error("the alarm hour is not marked")
	}
}

func todayEvent(a *adminHarness, id, event, user, actor, detail string, at time.Time) {
	a.db.Exec(`INSERT INTO audit_log (id, event, user_id, actor_id, detail, created_at) VALUES (?,?,?,?,?,?)`, id, event, user, actor, detail, at.Unix())
}

func TestTodayPage(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	cookie := a.signIn(t)
	body := func(path string) string { return a.get(path, cookie).Body.String() }

	if b := body("/"); !strings.Contains(b, "Let someone in") || !strings.Contains(b, "Nobody yet") {
		t.Error("a new install shows no first steps")
	}
	id := a.addUser(t, "sarah@example.com")
	a.users.SetDisplayName(ctx, id, "Sarah Chen")
	key, _ := a.h.apps.Discover(ctx, "immich.example.com")
	a.h.apps.Update(ctx, key, "Immich", false)
	now := time.Now()
	todayEvent(a, "1", "login.passkey", id, "immich.example.com", "", now)
	todayEvent(a, "2", "login.failure", id, "", "wrong password", now)
	todayEvent(a, "4", "login.success", id, "", "passwordless", now.AddDate(0, 0, -1))
	a.h.apps.Touch(ctx, id, key)

	b := body("/")
	for _, want := range []string{"1 sign-in.", "1 turned away.", "Sarah opened Immich", "with a passkey", "Sarah refused", `class="hour-row" href="/people/` + id + `"`, "<small>Immich with a passkey</small>", "Sarah signs in with email codes only", `class="app-tile letter"`} {
		if !strings.Contains(b, want) {
			t.Errorf("today is missing %q", want)
		}
	}
	if strings.Contains(b, "ZgotmplZ") {
		t.Error("a value was blocked by the template")
	}
	todayEvent(a, "3", "admin.login.passkey", a.adminID, "", "", now)
	if b = body("/"); !strings.Contains(b, "2 sign-ins.") || !strings.Contains(b, "to the admin panel with a passkey") {
		t.Error("an admin sign-in is not on the ring")
	}
	yesterday := now.AddDate(0, 0, -1).Format(dayFormat)
	b = body("/?day=" + yesterday)
	for _, want := range []string{"1 sign-in.", "Nobody turned away.", "Sarah signed in", "with an email code", "Back to today", "/?day=" + now.Format(dayFormat)} {
		if !strings.Contains(b, want) {
			t.Errorf("yesterday is missing %q", want)
		}
	}
	if strings.Contains(b, `class="todo"`) {
		t.Error("a past day shows the to do list")
	}
	for _, day := range []string{"2999-01-01", "nonsense", now.Format(dayFormat)} {
		if strings.Contains(body("/?day="+day), "Back to today") {
			t.Errorf("day %s is treated as the past", day)
		}
	}
}

func TestTodoListGroupsPeople(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	has := func(text string) bool {
		for _, item := range a.h.todoItems(ctx) {
			if item.Text == text {
				return true
			}
		}
		return false
	}
	var ids []string
	for i, name := range []string{"Ann A", "Bob B", "Cat C", "Dan D"} {
		id := a.addUser(t, fmt.Sprintf("u%d@example.com", i))
		a.users.SetDisplayName(ctx, id, name)
		ids = append(ids, id)
	}
	if !has("4 people use email codes only") {
		t.Error("four people are not counted")
	}
	a.db.Exec(`INSERT INTO passkeys (id,user_id,name,credential_id,credential_data,created_at) VALUES ('p',?,'k','ab','{}',1)`, ids[0])
	a.users.SetDisabled(ctx, ids[1], true)
	if !has("Cat and Dan use email codes only") {
		t.Errorf("items = %+v", a.h.todoItems(ctx))
	}
	a.users.CreatePending(ctx, "jonas@example.com", "x")
	if !has("jonas@example.com wants an account") {
		t.Error("a pending account is not listed")
	}
	a.users.CreatePending(ctx, "kim@example.com", "x")
	if !has("2 people want accounts") {
		t.Error("pending accounts are not counted")
	}
}

func TestOpenedAppsLightTheirHour(t *testing.T) {
	a := newAdminHarness(t)
	ctx := context.Background()
	id := a.addUser(t, "sarah@example.com")
	key, _ := a.h.apps.Discover(ctx, "sonarr.example.com")
	apps, _ := a.h.apps.List(ctx)
	day := time.Date(2026, 11, 28, 0, 0, 0, 0, time.Local)
	open := func(at time.Time) {
		a.db.Exec(`INSERT INTO app_opens (user_id, app_key, slot, at) VALUES (?,?,?,?)`, id, key, at.Unix()/900, at.Unix())
	}
	open(day.Add(3 * time.Hour))
	open(day.Add(3*time.Hour + 20*time.Minute))
	open(day.Add(8 * time.Hour))
	open(day.Add(9 * time.Hour))
	open(day.Add(25 * time.Hour))
	todayEvent(a, "1", "login.success", id, "sonarr.example.com", "sso", day.Add(8*time.Hour+time.Minute))
	entries, err := a.h.dayEntries(ctx, day, day.AddDate(0, 0, 1), apps)
	if err != nil || len(entries) != 3 {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
	dial := buildDial(entries, -1)
	for hour, want := range map[int]string{3: "on", 8: "on", 9: "on", 4: ""} {
		if dial[hour].Class != want {
			t.Errorf("hour %d = %q, want %q", hour, dial[hour].Class, want)
		}
	}
	if dial[3].Opens != 1 || dial[3].In != 0 || dial[8].In != 1 || dial[8].Opens != 0 {
		t.Errorf("3:00 %+v 8:00 %+v", dial[3], dial[8])
	}
	a.h.apps.Touch(ctx, id, key)
	a.h.apps.Touch(ctx, id, key)
	a.h.apps.Touch(ctx, id, "oidc:x")
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM app_opens WHERE at>?`, time.Now().Add(-time.Minute).Unix()).Scan(&n)
	if n != 1 {
		t.Errorf("two visits made %d rows", n)
	}
	if b := a.get("/", a.signIn(t)).Body.String(); !strings.Contains(b, "1 app opened.") || !strings.Contains(b, "1 opened") {
		t.Error("an opened app is not on the page")
	}
}

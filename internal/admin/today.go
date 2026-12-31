package admin

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/audit"
	gkbackup "github.com/chr0nzz/gatekeeper/internal/backup"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

const (
	dialHalf   = 230.0
	dialCorner = 150.0
	dialDash   = 0.7
	dialDot    = 27.0
	dialRows   = 4
	dayFormat  = "2006-01-02"
)

type dialHour struct {
	Class  string
	Offset string
	Title  string
	DotX   string
	DotY   string
	Hit    string
	Label  string
	Later  bool
	Rows   []dayEntry
	More   int
	In     int
	Opens  int
	Out    int
}

type todoItem struct {
	Text   string
	Action string
	URL    string
	Post   bool
}

type dayEntry struct {
	UserID  string
	Name    string
	App     string
	Icon    *queries.App
	Method  string
	At      time.Time
	Refused bool
	Opened  bool
}

func dialPerimeter() float64 {
	return 8*dialHalf - 8*dialCorner + 2*math.Pi*dialCorner
}

// dialPoint walks clockwise around the dial from the top and returns the point pushed out by the given distance.
func dialPoint(distance, out float64) (x, y float64) {
	flat := dialHalf - dialCorner
	arc := math.Pi * dialCorner / 2
	side := 2*flat + arc
	distance = math.Mod(distance, 4*side)
	turns := int(distance / side)
	d := distance - float64(turns)*side
	switch {
	case d < flat:
		x, y = d, -dialHalf-out
	case d < flat+arc:
		a := (d - flat) / dialCorner
		x, y = flat+(dialCorner+out)*math.Sin(a), -flat-(dialCorner+out)*math.Cos(a)
	default:
		x, y = dialHalf+out, -flat+(d-flat-arc)
	}
	for range turns {
		x, y = -y, x
	}
	return x, y
}

func buildDial(entries []dayEntry, alarmHour int) []dialHour {
	var in, opens, refused [24]int
	var rows [24][]dayEntry
	for _, e := range slices.Backward(entries) {
		rows[e.At.Hour()] = append(rows[e.At.Hour()], e)
		switch {
		case e.Refused:
			refused[e.At.Hour()]++
		case e.Opened:
			opens[e.At.Hour()]++
		default:
			in[e.At.Hour()]++
		}
	}
	unit := dialPerimeter() / 24
	hours := make([]dialHour, 24)
	for i := range hours {
		h := dialHour{
			Offset: fmt.Sprintf("%.2f", unit*dialDash/2-float64(i)*unit),
			Title:  fmt.Sprintf("%02d:00 to %02d:00, %s, %d refused", i, (i+1)%24, plural(in[i], "sign-in"), refused[i]),
			Hit:    fmt.Sprintf("%.1f", 0.5-float64(i)),
			Label:  fmt.Sprintf("%02d:00 to %02d:00", i, (i+1)%24),
			Rows:   rows[i][:min(dialRows, len(rows[i]))],
			More:   max(0, len(rows[i])-dialRows),
			In:     in[i],
			Opens:  opens[i],
			Out:    refused[i],
		}
		if opens[i] > 0 {
			h.Title += fmt.Sprintf(", %d opened", opens[i])
		}
		switch {
		case i == alarmHour:
			h.Class = "bad"
		case in[i]+opens[i] > 0:
			h.Class = "on"
		case refused[i] > 0:
			h.Class = "bad"
		}
		if refused[i] > 0 {
			x, y := dialPoint(float64(i)*unit, dialDot)
			h.DotX, h.DotY = fmt.Sprintf("%.1f", x), fmt.Sprintf("%.1f", y)
		}
		hours[i] = h
	}
	return hours
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func firstName(name string) string {
	if at := strings.IndexByte(name, '@'); at > 0 {
		return name[:at]
	}
	if fields := strings.Fields(name); len(fields) > 0 {
		return fields[0]
	}
	return name
}

func signInPhrase(event, detail, actor string) string {
	switch event {
	case audit.EventLoginPasskey:
		return "with a passkey"
	case audit.EventAdminLogin:
		return "to the admin panel"
	case audit.EventAdminLoginPasskey:
		return "to the admin panel with a passkey"
	case "login.qr":
		return "by phone"
	case "login.app":
		return "to the phone app"
	case "login.app_browser":
		return "in the browser from the phone app"
	case "login.social":
		if actor != "" {
			return "with " + strings.ToUpper(actor[:1]) + actor[1:]
		}
	case audit.EventLoginSuccess:
		switch detail {
		case "passwordless":
			return "with an email code"
		case "sso":
			return "already signed in"
		case "trusted-device":
			return "on a trusted device"
		}
		return "with a password"
	}
	return ""
}

func (h *Handlers) dayEntries(ctx context.Context, start, end time.Time, apps []queries.App) ([]dayEntry, error) {
	names := map[string]string{}
	icons := map[string]*queries.App{}
	for i, a := range apps {
		names[a.Name] = a.Name
		icons[a.Name] = &apps[i]
		if a.Host != "" {
			names[a.Host] = a.Name
		}
	}
	rows, err := h.db.QueryContext(ctx,
		`SELECT a.event, COALESCE(u.id,''), COALESCE(NULLIF(u.display_name,''), u.email, NULLIF(au.display_name,''), au.email, ''), COALESCE(a.actor_id,''), COALESCE(a.detail,''), a.created_at
		 FROM audit_log a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN admin_users au ON au.id=a.user_id
		 WHERE a.created_at>=? AND a.created_at<?
		   AND a.event IN ('login.success','login.passkey','login.social','login.qr','login.app','login.app_browser','admin.login','admin.login.passkey','login.failure','otp.failed','totp.failed','forwardauth.denied','admin.login_failed')
		 ORDER BY a.created_at`, start.Unix(), end.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []dayEntry
	for rows.Next() {
		var event, userID, name, actor, detail string
		var at int64
		if err := rows.Scan(&event, &userID, &name, &actor, &detail, &at); err != nil {
			return nil, err
		}
		e := dayEntry{UserID: userID, Name: firstName(name), At: time.Unix(at, 0), Method: signInPhrase(event, detail, actor)}
		switch event {
		case audit.EventLoginFailure, audit.EventOTPFailed, audit.EventTOTPFailed, audit.EventAdminLoginFailed, "forwardauth.denied":
			e.Refused = true
		}
		if event != "login.social" && actor != "" {
			e.App = actor
			if known, ok := names[actor]; ok {
				e.App = known
			}
			e.Icon = icons[e.App]
		}
		if e.Name == "" {
			e.Name = "Someone"
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return h.addOpens(ctx, out, start, end, apps)
}

// addOpens adds the forward-auth apps people opened without signing in again, once for each hour.
func (h *Handlers) addOpens(ctx context.Context, entries []dayEntry, start, end time.Time, apps []queries.App) ([]dayEntry, error) {
	type visit struct {
		user, app string
		hour      int
	}
	seen := map[visit]bool{}
	for _, e := range entries {
		if !e.Refused {
			seen[visit{e.UserID, e.App, e.At.Hour()}] = true
		}
	}
	byKey := map[string]*queries.App{}
	for i := range apps {
		byKey[apps[i].Key] = &apps[i]
	}
	rows, err := h.db.QueryContext(ctx,
		`SELECT u.id, COALESCE(NULLIF(u.display_name,''), u.email), o.app_key, o.at FROM app_opens o JOIN users u ON u.id=o.user_id
		 WHERE o.at>=? AND o.at<? ORDER BY o.at DESC`, start.Unix(), end.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, key string
		var at int64
		if err := rows.Scan(&id, &name, &key, &at); err != nil {
			return nil, err
		}
		app := byKey[key]
		if app == nil {
			continue
		}
		e := dayEntry{UserID: id, Name: firstName(name), App: app.Name, Icon: app, Method: "already signed in", At: time.Unix(at, 0), Opened: true}
		if v := (visit{id, app.Name, e.At.Hour()}); !seen[v] {
			seen[v] = true
			entries = append(entries, e)
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].At.Before(entries[j].At) })
	return entries, rows.Err()
}

func joinNames(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func (h *Handlers) todoItems(ctx context.Context) []todoItem {
	var out []todoItem
	users, _ := h.users.List(ctx)
	var pending, weak []queries.User
	now := time.Now().Unix()
	var locked int
	h.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT user_id) FROM otp_lockouts WHERE locked_until>?`, now).Scan(&locked)
	withPasskey := map[string]bool{}
	if rows, err := h.db.QueryContext(ctx, `SELECT DISTINCT user_id FROM passkeys`); err == nil {
		for rows.Next() {
			var id string
			rows.Scan(&id)
			withPasskey[id] = true
		}
		rows.Close()
	}
	for _, u := range users {
		switch {
		case u.PendingApproval:
			pending = append(pending, u)
		case !u.Disabled && !u.TOTPEnabled && !withPasskey[u.ID]:
			weak = append(weak, u)
		}
	}
	name := func(u queries.User) string {
		if u.DisplayName != "" {
			return u.DisplayName
		}
		return u.Email
	}
	switch {
	case len(pending) == 1:
		out = append(out, todoItem{name(pending[0]) + " wants an account", "Approve", "/people/" + pending[0].ID + "/approve", true})
	case len(pending) > 1:
		out = append(out, todoItem{fmt.Sprintf("%d people want accounts", len(pending)), "Review", "/people", false})
	}
	requests, _ := h.apps.Requests(ctx)
	switch {
	case len(requests) == 1:
		out = append(out, todoItem{firstName(requests[0].UserName) + " wants a key to " + requests[0].AppName, "Review", "/apps", false})
	case len(requests) > 1:
		out = append(out, todoItem{fmt.Sprintf("%d people want keys", len(requests)), "Review", "/apps", false})
	}
	if locked > 0 {
		out = append(out, todoItem{plural(locked, "account") + " locked after wrong codes", "Review", "/people", false})
	}
	switch {
	case len(weak) == 1:
		out = append(out, todoItem{firstName(name(weak[0])) + " signs in with email codes only", "Open", "/people/" + weak[0].ID, false})
	case len(weak) > 1 && len(weak) <= 3:
		var names []string
		for _, u := range weak {
			names = append(names, firstName(name(u)))
		}
		out = append(out, todoItem{joinNames(names) + " use email codes only", "Review", "/people", false})
	case len(weak) > 3:
		out = append(out, todoItem{fmt.Sprintf("%d people use email codes only", len(weak)), "Review", "/people", false})
	}
	if h.backupProblem() != "" {
		out = append(out, todoItem{"Backups are not working", "Fix", "/backups", false})
	} else if days, stale := h.backupAge(ctx); stale {
		item := todoItem{"No backup yet", "Set up", "/backups", false}
		if days >= 0 {
			item.Text = "Last backup was " + plural(days, "day") + " ago"
		}
		if gkbackup.BuildStorage(h.settings) != nil {
			item.Action, item.URL, item.Post = "Back up now", "/backups/now", true
		}
		out = append(out, item)
	}
	return out
}

func (h *Handlers) GetDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	day := today
	if t, err := time.ParseInLocation(dayFormat, r.URL.Query().Get("day"), now.Location()); err == nil && t.Before(today) {
		day = t
	}
	isToday := day.Equal(today)
	apps, err := h.apps.List(ctx)
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	entries, err := h.dayEntries(ctx, day, day.AddDate(0, 0, 1), apps)
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	var in, refused int
	openedApps := map[string]bool{}
	var last, lastRefused *dayEntry
	for i := range entries {
		if entries[i].Refused {
			refused++
			lastRefused = &entries[i]
			continue
		}
		last = &entries[i]
		if entries[i].Opened {
			openedApps[entries[i].App] = true
		} else {
			in++
		}
	}
	inText := plural(in, "sign-in")
	if in == 0 && len(openedApps) > 0 {
		inText = plural(len(openedApps), "app") + " opened"
	}
	data := map[string]interface{}{
		"DayLabel":    day.Format("Monday 2 January"),
		"IsToday":     isToday,
		"PrevDay":     day.AddDate(0, 0, -1).Format(dayFormat),
		"NextDay":     day.AddDate(0, 0, 1).Format(dayFormat),
		"Quiet":       in == 0 && len(openedApps) == 0 && refused == 0,
		"InText":      inText,
		"Refused":     refused,
		"Last":        last,
		"LastRefused": lastRefused,
		"DialLength":  fmt.Sprintf("%.2f", dialPerimeter()/24*dialDash),
		"DialGap":     fmt.Sprintf("%.2f", dialPerimeter()-dialPerimeter()/24*dialDash),
	}
	alarmHour := -1
	if isToday {
		var opened []queries.App
		for _, a := range apps {
			if a.LastAt >= day.Unix() {
				opened = append(opened, a)
			}
		}
		sort.Slice(opened, func(i, j int) bool { return opened[i].LastAt > opened[j].LastAt })
		if len(opened) > 7 {
			opened = opened[:7]
		}
		data["Opened"] = opened
		data["Todo"] = h.todoItems(ctx)
		if alarm := h.activeAlarm(ctx); alarm != nil {
			data["Alarm"] = alarm
			alarmHour = now.Hour()
		}
		var users int
		h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&users)
		var signIns int
		h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE event IN ('login.success','login.passkey','login.social','login.qr','login.app')`).Scan(&signIns)
		data["NewInstall"] = signIns == 0 && (users == 0 || len(apps) == 0)
		data["HasUsers"] = users > 0
		data["HasApps"] = len(apps) > 0
		me := "admin:" + h.adminIDFromRequest(r)
		passkeys, _ := h.passkeys.ListCredentials(ctx, me)
		authenticator, _ := h.totp.Enabled(ctx, me)
		data["Protected"] = len(passkeys) > 0 || authenticator
		data["HasEmail"] = h.settings.Get(ctx, "smtp_host", h.envSMTP.Host) != ""
	}
	dial := buildDial(entries, alarmHour)
	for i := range dial {
		dial[i].Later = isToday && i > now.Hour()
	}
	data["Dial"] = dial
	h.render(w, r, "admin_today.html", data)
}

package admin

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const logPage = 300

type logRow struct {
	Event   string
	Name    string
	UserURL string
	Text    string
	Time    string
	Full    string
	Address string
	Kind    string
}

type logDay struct {
	Label string
	Rows  []logRow
}

var logViews = map[string][]string{
	"in":      {"login.success", "login.passkey", "login.social", "login.qr", "login.app", "login.app_browser", "login.handoff", "app.opened", "admin.login", "admin.login.passkey"},
	"refused": {"login.failure", "admin.login_failed", "otp.failed", "otp.send_failed", "totp.failed", "forwardauth.denied", "password.reset_invalid", "password.change_refused", "admin.api_key_denied"},
}

// logPhrases say what a person did. %s is replaced by the detail.
var logPhrases = map[string]string{
	"login.failure":             "was refused",
	"login.handoff":             "reached another site",
	"login.app":                 "signed in to the phone app",
	"login.app_browser":         "opened the browser from the phone app",
	"login.qr_approved":         "approved a sign-in by phone",
	"admin.login":               "signed in to the admin panel",
	"admin.login.passkey":       "signed in to the admin panel with a passkey",
	"admin.login_failed":        "was refused at the admin panel",
	"admin.logout":              "signed out of the admin panel",
	"admin.setup":               "The first admin was made, %s",
	"admin.profile_updated":     "changed their display name",
	"admin.api_key_rotated":     "made a new API key",
	"admin.api_key_denied":      "used an API key on a page it may not open, %s",
	"admin.admin_created":       "made %s an admin",
	"admin.admin_deleted":       "removed the admin %s",
	"admin.password_set":        "set a password for",
	"otp.sent":                  "was sent an email code",
	"otp.send_failed":           "could not be sent an email code",
	"otp.verified":              "entered an email code",
	"otp.failed":                "entered a wrong email code",
	"totp.enrolled":             "set up an authenticator",
	"totp.verified":             "entered an authenticator code",
	"totp.failed":               "entered a wrong authenticator code",
	"totp.revoked":              "had their authenticator removed",
	"totp.recovery_used":        "used a recovery code",
	"totp.recovery_renewed":     "made new recovery codes",
	"passkey.registered":        "added a passkey",
	"passkey.revoked":           "had a passkey removed",
	"passkey.asked":             "asked for a passkey from",
	"password.change_refused":   "entered a wrong password while changing it",
	"password.changed":          "changed their password",
	"password.reset_requested":  "was sent a password reset",
	"password.reset_completed":  "reset their password",
	"password.reset_invalid":    "Someone used a password reset link that does not work",
	"session.revoked":           "had sessions ended",
	"session.oidc_logout":       "signed out of an app",
	"user.registered":           "made an account",
	"user.pending":              "asked for an account",
	"user.register_duplicate":   "tried to make a second account",
	"user.created":              "added",
	"user.approved":             "approved",
	"user.rejected":             "declined an account request",
	"user.disabled":             "disabled",
	"user.enabled":              "enabled",
	"user.deleted":              "deleted an account",
	"user.renamed":              "changed the name of",
	"user.username_changed":     "changed the username of",
	"user.email_verified":       "marked as verified the email of",
	"user.unlocked":             "unlocked",
	"user.devices_forgotten":    "forgot the trusted devices of",
	"user.passwordless_changed": "changed passwordless sign-in for",
	"social.linked":             "connected a social account",
	"social.unlinked":           "disconnected a social account",
	"social.settings_updated":   "changed social login",
	"settings.updated":          "changed the settings",
	"backup.settings_updated":   "changed the backup settings",
	"backup.created":            "made a backup",
	"backup.restored":           "restored the backup %s",
	"backup.uploaded":           "uploaded a backup to restore",
	"backup.deleted":            "deleted the backup %s",
	"client.created":            "added the app %s",
	"client.updated":            "changed the app %s",
	"client.deleted":            "deleted the app %s",
	"client.claim_added":        "added a claim, %s",
	"client.claim_removed":      "removed a claim, %s",
	"app.updated":               "changed the app %s",
	"app.deleted":               "removed the app %s",
	"key.requested":             "asked for a key to %s",
	"policy.created":            "made the rule %s",
	"policy.deleted":            "deleted the rule %s",
	"policy.sign_in_set":        "set the app sign-in for %s",
	"policy.sign_in_cleared":    "removed the app sign-in for %s",
	"group.created":             "made the group %s",
	"group.deleted":             "deleted the group %s",
	"invite.created":            "made an invite",
	"invite.revoked":            "deleted an invite",
	"webhook.created":           "added the notification %s",
	"webhook.updated":           "changed the notification %s",
	"webhook.toggled":           "turned the notification %s on or off",
	"webhook.tested":            "tested the notification %s",
	"webhook.deleted":           "deleted the notification %s",
}

// logPairs say what an admin did to a person, around that person's name.
var logPairs = map[string][2]string{
	"key.given":                {"gave", "a key to %s"},
	"key.taken":                {"took from", "the key to %s"},
	"key.request_declined":     {"declined", "asking for %s"},
	"policy.member_added":      {"added", "to the rule %s"},
	"policy.member_removed":    {"removed", "from the rule %s"},
	"group.member_added":       {"added", "to the group %s"},
	"group.member_removed":     {"removed", "from the group %s"},
	"totp.revoked":             {"removed the authenticator of", ""},
	"passkey.revoked":          {"removed a passkey of", ""},
	"session.revoked":          {"signed out", ""},
	"password.reset_requested": {"sent a password reset to", ""},
	"user.deleted":             {"deleted", ""},
}

func logKind(event string, byAdmin bool) string {
	for kind, events := range logViews {
		for _, e := range events {
			if e == event {
				return kind
			}
		}
	}
	if byAdmin {
		return "change"
	}
	return "info"
}

type logNames map[string]string

func (h *Handlers) logNames(ctx context.Context) logNames {
	out := logNames{}
	for _, query := range []string{
		`SELECT id, name FROM policies`, `SELECT id, name FROM groups`, `SELECT client_id, name FROM oidc_clients`,
		`SELECT host, name FROM forward_apps`, `SELECT 'fa:'||id, name FROM forward_apps`, `SELECT 'oidc:'||client_id, name FROM oidc_clients`, `SELECT id, name FROM webhooks`,
	} {
		rows, err := h.db.QueryContext(ctx, query)
		if err != nil {
			continue
		}
		for rows.Next() {
			var id, name string
			if rows.Scan(&id, &name) == nil {
				out[id] = name
			}
		}
		rows.Close()
	}
	return out
}

func (n logNames) of(id string) string {
	if name := n[id]; name != "" {
		return name
	}
	return id
}

func withDetail(phrase, detail string) string {
	if strings.Contains(phrase, "%s") {
		if detail == "" {
			return strings.TrimRight(strings.ReplaceAll(phrase, "%s", ""), " ,")
		}
		return strings.ReplaceAll(phrase, "%s", detail)
	}
	return phrase
}

// logSentence returns who acted and what they did.
func logSentence(event, user, actor, actorID, detail string, byAdmin bool, names logNames) (name, text string) {
	name = user
	named := names.of(detail)
	if byAdmin && actor != "" && actor != user {
		name = actor
		if pair, ok := logPairs[event]; ok && user != "" {
			return name, strings.TrimSpace(pair[0] + " " + user + " " + withDetail(pair[1], named))
		}
		phrase := withDetail(logPhrases[event], named)
		if phrase == "" {
			phrase = event
		}
		if user != "" && !strings.Contains(logPhrases[event], "%s") {
			phrase += " " + user
		}
		return name, phrase
	}
	app := ""
	if actorID != "" && event != "login.social" {
		app = names.of(actorID)
	}
	switch event {
	case "login.success", "login.passkey", "login.qr", "login.social":
		text = "signed in"
		if app != "" {
			text = "opened " + app
		}
		if how := signInPhrase(event, detail, actorID); strings.HasPrefix(how, "already") {
			text += ", " + how
		} else if how != "" {
			text += " " + how
		}
		return name, text
	case "app.opened":
		return name, "opened " + app + ", already signed in"
	case "forwardauth.denied":
		return name, withDetail("was refused at %s, no key", app)
	case "login.handoff":
		return name, withDetail("reached %s", app)
	case "login.failure", "admin.login_failed":
		return name, withDetail(logPhrases[event]+", %s", detail)
	}
	if pair, ok := logPairs[event]; ok && logPhrases[event] == "" {
		return name, strings.TrimSpace(pair[0] + " " + withDetail(pair[1], named))
	}
	if text = withDetail(logPhrases[event], named); text == "" {
		text = event
	}
	if strings.HasPrefix(text, "Someone ") || strings.HasPrefix(text, "The ") {
		return "", text
	}
	return name, text
}

// logSource is the audit log with the forward-auth apps people opened without signing in again, once for each hour.
const logSource = `SELECT event, user_id, actor_id, ip, detail, created_at, rowid AS n FROM audit_log WHERE created_at>=? AND created_at<=?
	UNION ALL
	SELECT 'app.opened', o.user_id, f.host, '', f.name, MAX(o.at), 0 FROM app_opens o JOIN forward_apps f ON 'fa:'||f.id=o.app_key
	WHERE o.at>=? AND NOT EXISTS (
		SELECT 1 FROM audit_log s WHERE s.user_id=o.user_id AND s.actor_id=f.host AND s.created_at/3600=o.at/3600
		AND s.event IN ('login.success','login.passkey','login.qr','login.handoff'))
	GROUP BY o.user_id, o.app_key, o.at/3600`

func (h *Handlers) GetAudit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	view, find := q.Get("show"), strings.TrimSpace(q.Get("find"))
	days := 1
	if n, err := strconv.Atoi(q.Get("days")); err == nil && n >= 0 {
		days = n
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)

	var since int64
	if days > 0 {
		since = time.Unix(startOfToday(), 0).AddDate(0, 0, 1-days).Unix()
	}
	until := int64(math.MaxInt64)
	if before > 0 {
		until = before
	}
	conds := []string{"a.created_at<=?"}
	args := []interface{}{since, until, since, until}
	switch view {
	case "in", "refused":
		conds = append(conds, "a.event IN (?"+strings.Repeat(",?", len(logViews[view])-1)+")")
		for _, e := range logViews[view] {
			args = append(args, e)
		}
	case "changes":
		conds = append(conds, "aa.id IS NOT NULL AND a.event NOT IN ('admin.login','admin.login.passkey','admin.login_failed','admin.logout')")
	default:
		view = ""
	}
	if find != "" {
		conds = append(conds, "(a.event LIKE ? OR a.ip LIKE ? OR a.detail LIKE ? OR a.actor_id LIKE ? OR u.email LIKE ? OR u.display_name LIKE ? OR au.email LIKE ? OR aa.email LIKE ? OR aa.display_name LIKE ?)")
		for range 9 {
			args = append(args, "%"+find+"%")
		}
	}
	query := `SELECT a.event, COALESCE(NULLIF(u.display_name,''), u.email, NULLIF(au.display_name,''), au.email, ''), COALESCE(u.id,''),
		COALESCE(NULLIF(aa.display_name,''), aa.email, ''), COALESCE(a.actor_id,''), (aa.id IS NOT NULL), COALESCE(a.ip,''), COALESCE(a.detail,''), a.created_at
		FROM (` + logSource + `) a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN admin_users au ON au.id=a.user_id LEFT JOIN admin_users aa ON aa.id=a.actor_id`
	query += " WHERE " + strings.Join(conds, " AND ")
	rows, err := h.db.QueryContext(ctx, query+fmt.Sprintf(" ORDER BY a.created_at DESC, a.n DESC LIMIT %d", logPage+1), args...)
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	type raw struct {
		event, user, userID, actor, actorID, ip, detail string
		byAdmin                                         bool
		at                                              int64
	}
	var found []raw
	for rows.Next() {
		var x raw
		if rows.Scan(&x.event, &x.user, &x.userID, &x.actor, &x.actorID, &x.byAdmin, &x.ip, &x.detail, &x.at) == nil {
			found = append(found, x)
		}
	}
	rows.Close()

	older := ""
	if len(found) > logPage {
		older = strconv.FormatInt(found[logPage].at, 10)
		found = found[:logPage]
	}
	names := h.logNames(ctx)
	today := time.Unix(startOfToday(), 0)
	var list []logDay
	for _, x := range found {
		at := time.Unix(x.at, 0)
		label := at.Format("Monday 2 January")
		switch at.Format(dayFormat) {
		case today.Format(dayFormat):
			label = "Today"
		case today.AddDate(0, 0, -1).Format(dayFormat):
			label = "Yesterday"
		}
		if len(list) == 0 || list[len(list)-1].Label != label {
			list = append(list, logDay{Label: label})
		}
		row := logRow{Event: x.event, Time: at.Format("15:04"), Full: at.Format("2006-01-02 15:04:05") + ", " + x.event, Kind: logKind(x.event, x.byAdmin), Address: x.ip}
		if host, _, err := net.SplitHostPort(x.ip); err == nil {
			row.Address = host
		}
		row.Name, row.Text = logSentence(x.event, x.user, x.actor, x.actorID, x.detail, x.byAdmin, names)
		if row.Name == "" && strings.ToLower(row.Text[:1]) == row.Text[:1] {
			row.Name = "Someone"
		}
		if x.userID != "" && row.Name == x.user {
			row.UserURL = h.adminBase + "/people/" + x.userID
		}
		list[len(list)-1].Rows = append(list[len(list)-1].Rows, row)
	}
	link := func(days int, view string) string {
		v := url.Values{"days": {strconv.Itoa(days)}}
		if view != "" {
			v.Set("show", view)
		}
		if find != "" {
			v.Set("find", find)
		}
		return h.adminBase + "/log?" + v.Encode()
	}
	type option struct {
		Label string
		URL   string
		On    bool
	}
	var views, ranges []option
	for _, o := range [][2]string{{"All", ""}, {"Came in", "in"}, {"Refused", "refused"}, {"Changes", "changes"}} {
		views = append(views, option{o[0], link(days, o[1]), view == o[1]})
	}
	for _, o := range []struct {
		label string
		days  int
	}{{"Today", 1}, {"7 days", 7}, {"30 days", 30}, {"90 days", 90}, {"All", 0}} {
		ranges = append(ranges, option{o.label, link(o.days, view), days == o.days})
	}
	title := map[int]string{0: "Everything,", 1: "Today,"}[days]
	if title == "" {
		title = plural(days, "day") + ","
	}
	if older != "" {
		older = link(days, view) + "&before=" + older
	}
	h.render(w, r, "admin_audit.html", map[string]interface{}{
		"Days": list, "Views": views, "Ranges": ranges, "Find": find, "Show": view, "Range": days, "Title": title,
		"Count": len(found), "Older": older, "Later": before > 0, "First": link(days, view),
	})
}

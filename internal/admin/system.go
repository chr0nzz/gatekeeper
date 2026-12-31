package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/go-chi/chi/v5"
)

type settingNumber struct {
	Label    string
	Min, Max int
}

type settingSection struct {
	Title   string
	Text    []string
	Lists   []string
	Checks  []string
	Numbers map[string]settingNumber
}

var settingSections = map[string]settingSection{
	"email": {Title: "Email",
		Text:    []string{"smtp_host", "smtp_username", "smtp_from", "smtp_tls", "email_sender_name"},
		Numbers: map[string]settingNumber{"smtp_port": {"The port", 1, 65535}}},
	"email-design": {Title: "Email design",
		Text: []string{"email_logo_url", "email_accent_color"}},
	"signup": {Title: "Sign-up",
		Text:   []string{"registration_mode"},
		Lists:  []string{"registration_allowed_domains", "allowed_email_domains"},
		Checks: []string{"key_requests_enabled"}},
	"passwords": {Title: "Passwords",
		Checks:  []string{"password_require_uppercase", "password_require_number", "password_require_symbol"},
		Numbers: map[string]settingNumber{"password_min_length": {"The shortest password", auth.MinConfigurablePasswordLength, 128}}},
	"sessions": {Title: "Sessions",
		Numbers: map[string]settingNumber{
			"session_ttl_hours":    {"The sign-out time", 1, 720},
			"session_max_days":     {"The longest session", 0, 3650},
			"app_session_days":     {"The app sign-out time", 1, 365},
			"audit_retention_days": {"The log", 0, 3650},
		}},
	"look":      {Title: "Look", Text: []string{"login_app_name", "login_tagline", "login_logo_url"}},
	"redirects": {Title: "Allowed redirects", Lists: []string{"redirect_allowed_hosts"}},
	"key":       {Title: "Signing key"},
}

var signupModes = map[string]string{
	"disabled":    "Closed",
	"invite_only": "By invite",
	"open":        "Open to everyone",
	"approval":    "By approval",
}

type systemTile struct {
	Name  string
	Text  string
	URL   string
	State string
}

func (h *Handlers) settingValues(ctx context.Context) map[string]string {
	defaults := map[string]string{
		"smtp_host": h.envSMTP.Host, "smtp_port": intStr(h.envSMTP.Port), "smtp_username": h.envSMTP.Username,
		"smtp_from": h.envSMTP.From, "smtp_tls": h.envSMTP.TLS, "email_accent_color": "#0b7f66",
		"registration_mode": h.envDefaults.RegistrationMode, "registration_allowed_domains": h.envDefaults.RegistrationAllowedDomains,
		"allowed_email_domains": h.envDefaults.AllowedDomains, "key_requests_enabled": "1",
		"session_ttl_hours": strconv.Itoa(h.envDefaults.SessionTTLHours), "session_max_days": "30", "app_session_days": "30", "audit_retention_days": "90",
	}
	out := map[string]string{"password_min_length": strconv.Itoa(h.passwordPolicy(ctx).MinLength)}
	for _, section := range settingSections {
		for _, key := range slices.Concat(section.Text, section.Lists, section.Checks) {
			out[key] = h.settings.Get(ctx, key, defaults[key])
		}
		for key := range section.Numbers {
			if key != "password_min_length" {
				out[key] = h.settings.Get(ctx, key, defaults[key])
			}
		}
	}
	if out["email_accent_color"] == "" {
		out["email_accent_color"] = defaults["email_accent_color"]
	}
	return out
}

func daysText(value string) string {
	n, _ := strconv.Atoi(value)
	return plural(n, "day")
}

func daysAgo(days int) string {
	if days == 0 {
		return "today"
	}
	return plural(days, "day") + " ago"
}

func (h *Handlers) systemTiles(ctx context.Context) []systemTile {
	v := h.settingValues(ctx)
	state := func(on bool) string {
		if on {
			return "on-soft"
		}
		return ""
	}
	choose := func(on bool, text string) string {
		if on {
			return text
		}
		return "Not changed"
	}

	email := systemTile{"Email", "Not set up", "/system/email", "bad"}
	if v["smtp_host"] != "" {
		email.Text, email.State = "Sending from "+v["smtp_from"], "on-soft"
	}

	backups := systemTile{"Backups", "None yet", "/backups", "bad"}
	days, stale := h.backupAge(ctx)
	if days >= 0 {
		backups.Text = "Last one " + daysAgo(days)
	}
	if !stale {
		backups.State = "on-soft"
	}
	if h.backupProblem() != "" {
		backups.Text, backups.State = "Not working", "bad"
	}

	var providers []string
	for _, p := range socialProviders {
		if h.settings.Get(ctx, "social_"+p.Key+"_enabled", "0") == "1" {
			providers = append(providers, p.Name)
		}
	}
	social := systemTile{"Social login", "Off", "/social", state(len(providers) > 0)}
	switch len(providers) {
	case 0:
	case 1:
		social.Text = providers[0] + " is on"
	default:
		social.Text = joinNames(providers) + " are on"
	}

	signup := systemTile{"Sign-up", signupModes[v["registration_mode"]], "/system/signup", state(v["registration_mode"] != "disabled" && v["registration_mode"] != "")}
	if signup.Text == "" {
		signup.Text = "Closed"
	}

	policy := h.passwordPolicy(ctx)
	rules := fmt.Sprintf("%d characters", policy.MinLength)
	for _, rule := range []struct {
		on   bool
		text string
	}{{policy.RequireUpper, "a capital"}, {policy.RequireNumber, "a number"}, {policy.RequireSymbol, "a symbol"}} {
		if rule.on {
			rules += ", " + rule.text
		}
	}
	changed := policy != (auth.PasswordPolicy{MinLength: auth.DefaultPasswordMinLength})

	hours, _ := strconv.Atoi(v["session_ttl_hours"])
	session := plural(hours, "hour")
	if v["session_max_days"] != "0" {
		session += ", " + daysText(v["session_max_days"]) + " at most"
	}

	hooks, _ := h.webhooks.ListWebhooks(ctx)
	var alerts []string
	for _, wh := range hooks {
		if wh.Enabled {
			alerts = append(alerts, wh.Name)
		}
	}
	notifications := systemTile{"Notifications", "Off", "/notifications", state(len(alerts) > 0)}
	if len(alerts) > 2 {
		notifications.Text = fmt.Sprintf("%d are on", len(alerts))
	} else if len(alerts) > 0 {
		notifications.Text = joinNames(alerts)
	}

	look := v["login_app_name"] != "" || v["login_tagline"] != "" || v["login_logo_url"] != ""
	lookText := v["login_app_name"]
	if lookText == "" {
		lookText = "Changed"
	}

	hosts := auth.ParseHostList(v["redirect_allowed_hosts"])

	key := systemTile{"Signing key", "Missing", "/system/key", "bad"}
	if status, err := h.oidcStorage.SigningKeyStatus(ctx); err == nil {
		key.Text, key.State = "Changes in "+plural(max(0, int(time.Until(status.RotatesAt).Hours()/24)), "day"), "on-soft"
	}

	version := systemTile{"Version", h.version, "/version", "on-soft"}
	if h.upToDate() {
		version.Text += ", up to date"
	}
	if h.cachedHasUpdate(ctx) {
		version.Text, version.State = h.version+", update ready", "bad"
	}

	return []systemTile{
		email, backups, social, signup,
		{"Passwords", rules, "/system/passwords", state(changed)},
		{"Sessions", session, "/system/sessions", state(v["session_ttl_hours"] != "8" || v["session_max_days"] != "30" || v["app_session_days"] != "30" || v["audit_retention_days"] != "90")},
		notifications,
		{"Admins", peopleCount(h.admins.Count(ctx)), "/admins", "on-soft"},
		{"Look", choose(look, lookText), "/system/look", state(look)},
		{"Allowed redirects", choose(len(hosts) > 0, plural(len(hosts), "domain")), "/system/redirects", state(len(hosts) > 0)},
		key, version,
	}
}

func (h *Handlers) upToDate() bool {
	h.updateCache.mu.Lock()
	defer h.updateCache.mu.Unlock()
	return h.updateCache.result != nil && h.updateCache.result.Latest != "" && !h.updateCache.result.HasUpdate
}

func (h *Handlers) GetSettings(w http.ResponseWriter, r *http.Request) {
	tiles := h.systemTiles(r.Context())
	var set, bad int
	for _, t := range tiles {
		switch t.State {
		case "on-soft":
			set++
		case "bad":
			bad++
		}
	}
	h.render(w, r, "admin_settings.html", map[string]interface{}{"Tiles": tiles, "Set": set, "Bad": bad})
}

func (h *Handlers) GetSetting(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "section")
	section, ok := settingSections[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	data := map[string]interface{}{
		"Section": id,
		"Title":   section.Title,
		"V":       h.settingValues(ctx),
		"Modes":   signupModes,
		"Error":   r.URL.Query().Get("err"),
		"Success": r.URL.Query().Get("ok"),
		"BaseURL": h.baseURL,
	}
	lists := map[string][]string{}
	for _, key := range section.Lists {
		lists[key] = auth.ParseHostList(h.settingValues(ctx)[key])
	}
	data["Lists"] = lists
	if id == "key" {
		if status, err := h.oidcStorage.SigningKeyStatus(ctx); err == nil {
			data["Key"] = status
		}
	}
	h.render(w, r, "admin_setting.html", data)
}

func (h *Handlers) PostSetting(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "section")
	section, ok := settingSections[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	back := h.adminBase + "/system/" + id
	ctx := r.Context()
	r.ParseForm()
	for key, number := range section.Numbers {
		if !r.Form.Has(key) {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(r.FormValue(key))); err != nil || n < number.Min || n > number.Max {
			msg := fmt.Sprintf("%s must be between %d and %d.", number.Label, number.Min, number.Max)
			http.Redirect(w, r, back+"?err="+url.QueryEscape(msg), http.StatusSeeOther)
			return
		}
	}
	if mode := strings.TrimSpace(r.FormValue("registration_mode")); id == "signup" && r.Form.Has("registration_mode") && signupModes[mode] == "" {
		http.Redirect(w, r, back+"?err="+url.QueryEscape("Choose how people sign up."), http.StatusSeeOther)
		return
	}
	for _, key := range section.Lists {
		for _, entry := range auth.ParseHostList(strings.Join(r.Form[key], ",")) {
			if strings.Trim(entry, "@") == "" {
				http.Redirect(w, r, back+"?err="+url.QueryEscape(entry+" is not a domain."), http.StatusSeeOther)
				return
			}
		}
	}
	for key := range section.Numbers {
		if r.Form.Has(key) {
			h.settings.Set(ctx, key, strings.TrimSpace(r.FormValue(key)))
		}
	}
	for _, key := range section.Text {
		if r.Form.Has(key) {
			h.settings.Set(ctx, key, strings.TrimSpace(r.FormValue(key)))
		}
	}
	for _, key := range section.Lists {
		if r.Form.Has(key) {
			list := auth.ParseHostList(strings.Join(r.Form[key], ","))
			for i := range list {
				list[i] = strings.TrimPrefix(list[i], "@")
			}
			h.settings.Set(ctx, key, strings.Join(list, ","))
		}
	}
	for _, key := range section.Checks {
		value := "0"
		if r.FormValue(key) == "1" {
			value = "1"
		}
		h.settings.Set(ctx, key, value)
	}
	if pw := r.FormValue("smtp_password"); id == "email" && pw != "" {
		h.settings.Set(ctx, "smtp_password", pw)
	}
	if days, err := strconv.Atoi(strings.TrimSpace(r.FormValue("audit_retention_days"))); id == "sessions" && err == nil && days > 0 {
		cutoff := time.Now().AddDate(0, 0, -days).Unix()
		h.db.ExecContext(ctx, `DELETE FROM audit_log WHERE created_at < ?`, cutoff)
		h.db.ExecContext(ctx, `DELETE FROM app_opens WHERE at < ?`, cutoff)
	}
	h.auditLog.Log(ctx, "settings.updated", "", h.adminIDFromRequest(r), r.RemoteAddr, section.Title)
	http.Redirect(w, r, back+"?ok=Saved.", http.StatusSeeOther)
}

func (h *Handlers) PostTestEmail(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	to := h.adminEmailFromRequest(r)
	result := "?ok=" + url.QueryEscape("Sent to "+to+".")
	if err := h.mailer.SendTest(r.Context(), to); err != nil {
		result = "?err=" + url.QueryEscape("The email was not sent: "+err.Error())
	}
	http.Redirect(w, r, h.adminBase+"/system/email"+result, http.StatusSeeOther)
}

package admin

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/audit"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/go-chi/chi/v5"
)

const foldPeopleAbove = 20

type personRow struct {
	User     queries.User
	Name     string
	Strength string
	Weak     bool
	Off      bool
	Search   string
	Slots    []keySlot
}

type personSection struct {
	Name string
	Open bool
	Rows []personRow
}

func personName(u queries.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Email
}

// signInStrength describes how a person signs in, and reports whether that is an email code alone.
func signInStrength(u queries.User, passkeys int, locked bool) (text string, weak, off bool) {
	switch {
	case u.Disabled:
		return "Disabled", false, true
	case locked:
		return "Locked after wrong codes", true, false
	case passkeys > 0 && u.TOTPEnabled:
		return "Passkey and authenticator", false, false
	case passkeys > 0:
		return "Passkey", false, false
	case u.TOTPEnabled:
		return "Authenticator", false, false
	}
	return "Email code only", true, false
}

func startOfToday() int64 {
	now := time.Now()
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
}

func userSlots(userID string, apps []queries.App, members map[string]map[string]bool, last map[string]map[string]int64) []keySlot {
	today := startOfToday()
	slots := make([]keySlot, 0, len(apps))
	for _, a := range apps {
		slot := keySlot{AppKey: a.Key, App: a, State: "none", LastAt: last[userID][a.Key]}
		if a.PolicyID == "" {
			slot.State = "open"
		} else if members[a.PolicyID][userID] {
			slot.State = "key"
		}
		slot.Used = slot.State != "none" && slot.LastAt >= today
		slots = append(slots, slot)
	}
	return slots
}

func (h *Handlers) countByUser(ctx context.Context, query string, args ...interface{}) map[string]int {
	out := map[string]int{}
	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var n int
		if rows.Scan(&id, &n) == nil {
			out[id] = n
		}
	}
	return out
}

func (h *Handlers) GetUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := h.users.List(ctx)
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	apps, _ := h.apps.List(ctx)
	members, _ := h.apps.Members(ctx)
	last, _ := h.apps.LastAccess(ctx)
	passkeys := h.countByUser(ctx, `SELECT user_id, COUNT(*) FROM passkeys GROUP BY user_id`)
	locked := h.countByUser(ctx, `SELECT user_id, COUNT(*) FROM otp_lockouts WHERE locked_until>? GROUP BY user_id`, time.Now().Unix())

	var pending []queries.User
	var rows []personRow
	weak := 0
	for _, u := range users {
		if u.PendingApproval {
			pending = append(pending, u)
			continue
		}
		row := personRow{User: u, Name: personName(u), Slots: userSlots(u.ID, apps, members, last)}
		row.Strength, row.Weak, row.Off = signInStrength(u, passkeys[u.ID], locked[u.ID] > 0)
		row.Search = strings.ToLower(row.Name + " " + u.Email + " " + u.Username + " " + row.Strength)
		if row.Weak {
			weak++
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool { return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name) })

	size := "lg"
	switch {
	case len(apps) > 12:
		size = "sm"
	case len(apps) > 6:
		size = "md"
	}
	h.render(w, r, "admin_users.html", map[string]interface{}{
		"Apps":      apps,
		"Sections":  h.peopleSections(ctx, rows),
		"Pending":   pending,
		"Total":     len(rows),
		"TotalText": peopleCount(len(rows)),
		"Weak":      weak,
		"SlotSize":  size,
		"Success":   map[string]string{"deleted": "Account deleted.", "approved": "Account approved.", "created": "Account created."}[r.URL.Query().Get("ok")],
	})
}

func peopleCount(n int) string {
	if n == 1 {
		return "1 person"
	}
	return fmt.Sprintf("%d people", n)
}

// peopleSections folds a long list by group. Each person appears under their first group.
func (h *Handlers) peopleSections(ctx context.Context, rows []personRow) []personSection {
	if len(rows) <= foldPeopleAbove {
		return []personSection{{Open: true, Rows: rows}}
	}
	first := map[string]string{}
	found, err := h.db.QueryContext(ctx, `SELECT gm.user_id, MIN(g.name) FROM group_members gm JOIN groups g ON g.id=gm.group_id GROUP BY gm.user_id`)
	if err != nil {
		return []personSection{{Open: true, Rows: rows}}
	}
	defer found.Close()
	for found.Next() {
		var user, group string
		if found.Scan(&user, &group) == nil {
			first[user] = group
		}
	}
	byName := map[string]*personSection{}
	var names []string
	for _, row := range rows {
		name := first[row.User.ID]
		if byName[name] == nil {
			byName[name] = &personSection{Name: name}
			names = append(names, name)
		}
		byName[name].Rows = append(byName[name].Rows, row)
	}
	sort.Slice(names, func(i, j int) bool { return names[j] == "" || names[i] != "" && names[i] < names[j] })
	if len(names) == 1 {
		return []personSection{{Open: true, Rows: rows}}
	}
	out := make([]personSection, 0, len(names))
	for i, name := range names {
		section := *byName[name]
		if name == "" {
			section.Name = "No group"
		}
		section.Open = i == 0
		out = append(out, section)
	}
	return out
}

func (h *Handlers) GetUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	user, err := h.users.GetByID(ctx, id)
	if err != nil || user == nil {
		http.NotFound(w, r)
		return
	}
	passkeys, _ := h.passkeys.ListCredentials(ctx, id)
	recoveryCodes, _ := h.totp.RecoveryCodeCount(ctx, id)
	sessions, _ := h.sessions.ListUserSessions(ctx, id, "")
	trusted, _ := h.trustedDevices.List(ctx, id)
	apps, _ := h.apps.List(ctx)
	members, _ := h.apps.Members(ctx)
	last, _ := h.apps.LastAccess(ctx)

	var lockedUntil sql.NullInt64
	h.db.QueryRowContext(ctx, `SELECT MAX(locked_until) FROM otp_lockouts WHERE user_id=?`, id).Scan(&lockedUntil)
	locked := lockedUntil.Valid && lockedUntil.Int64 > time.Now().Unix()

	userGroups, _ := h.groups.GetUserGroups(ctx, id)
	groups := h.groupMemberships(ctx, id)

	var newest *queries.App
	var newestAt int64
	for i := range apps {
		if at := last[id][apps[i].Key]; at > newestAt {
			newest, newestAt = &apps[i], at
		}
	}
	existingAdmin, _ := h.admins.GetByEmail(ctx, user.Email)
	strength, weak, off := signInStrength(*user, len(passkeys), locked)

	emailVerified, err := h.users.EmailVerified(ctx, id)
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}

	successMessages := map[string]string{
		"reset_sent":     "Password reset email sent.",
		"passkey_asked":  "Email sent asking for a passkey.",
		"admin_promoted": "Admin account created. They can now sign in to the admin panel.",
		"saved":          "Saved.",
		"password":       "Password set. They choose a new one at the next sign-in.",
	}
	h.render(w, r, "admin_user_detail.html", map[string]interface{}{
		"User":          user,
		"Name":          personName(*user),
		"Strength":      strength,
		"Weak":          weak,
		"Off":           off,
		"Locked":        locked,
		"Passkeys":      passkeys,
		"RecoveryCodes": recoveryCodes,
		"Sessions":      sessions,
		"Trusted":       len(trusted),
		"Groups":        groups,
		"GroupNames":    userGroups,
		"Slots":         userSlots(id, apps, members, last),
		"Newest":        newest,
		"NewestAt":      newestAt,
		"IsAdmin":       existingAdmin != nil,
		"HasPassword":   user.PasswordHash != "",
		"EmailVerified": emailVerified,
		"Error":         h.userErrors(ctx)[r.URL.Query().Get("err")],
		"Success":       successMessages[r.URL.Query().Get("success")],
	})
}

func (h *Handlers) PostUserName(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	name := strings.TrimSpace(r.FormValue("display_name"))
	if err := h.users.SetDisplayName(r.Context(), id, name); err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), "user.renamed", id, h.adminIDFromRequest(r), r.RemoteAddr, name)
	http.Redirect(w, r, h.adminBase+"/people/"+id+"?success=saved", http.StatusSeeOther)
}

var usernameErrors = map[error]string{
	queries.ErrUsernameInvalid: "username_invalid",
	queries.ErrUsernameTaken:   "username_taken",
	queries.ErrUsernameHeld:    "username_held",
}

func (h *Handlers) PostUserUsername(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	name := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	if err := h.users.SetUsername(r.Context(), id, name); err != nil {
		if code, ok := usernameErrors[err]; ok {
			http.Redirect(w, r, h.adminBase+"/people/"+id+"/username?err="+code, http.StatusSeeOther)
			return
		}
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), "user.username_changed", id, h.adminIDFromRequest(r), r.RemoteAddr, name)
	http.Redirect(w, r, h.adminBase+"/people/"+id+"?success=saved", http.StatusSeeOther)
}

func (h *Handlers) PostUserVerifyEmail(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	if err := h.users.MarkEmailVerified(r.Context(), id); err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), "user.email_verified", id, h.adminIDFromRequest(r), r.RemoteAddr, "")
	http.Redirect(w, r, h.adminBase+"/people/"+id+"?success=saved", http.StatusSeeOther)
}

func (h *Handlers) PostUserSessionRevoke(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	if err := h.sessions.RevokeSession(r.Context(), id, chi.URLParam(r, "session")); err != nil {
		http.Error(w, "The device could not be signed out. Try again.", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), audit.EventSessionRevoked, id, h.adminIDFromRequest(r), r.RemoteAddr, "admin-one")
	http.Redirect(w, r, h.adminBase+"/people/"+id, http.StatusSeeOther)
}

func (h *Handlers) PostUserForgetDevices(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	h.trustedDevices.RevokeAll(r.Context(), id)
	h.auditLog.Log(r.Context(), "user.devices_forgotten", id, h.adminIDFromRequest(r), r.RemoteAddr, "")
	http.Redirect(w, r, h.adminBase+"/people/"+id, http.StatusSeeOther)
}

func (h *Handlers) PostUserUnlock(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	h.db.ExecContext(r.Context(), `DELETE FROM otp_lockouts WHERE user_id=?`, id)
	h.auditLog.Log(r.Context(), "user.unlocked", id, h.adminIDFromRequest(r), r.RemoteAddr, "")
	http.Redirect(w, r, h.adminBase+"/people/"+id+"?success=saved", http.StatusSeeOther)
}

func (h *Handlers) PostUserPasskeyDelete(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	if strings.HasPrefix(id, "admin:") {
		http.NotFound(w, r)
		return
	}
	h.passkeys.DeleteCredential(r.Context(), id, chi.URLParam(r, "passkey"))
	h.auditLog.Log(r.Context(), audit.EventPasskeyRevoked, id, h.adminIDFromRequest(r), r.RemoteAddr, "admin")
	http.Redirect(w, r, h.adminBase+"/people/"+id, http.StatusSeeOther)
}

type groupMembership struct {
	queries.Group
	IsMember bool
}

func (h *Handlers) groupMemberships(ctx context.Context, userID string) []groupMembership {
	names, _ := h.groups.GetUserGroups(ctx, userID)
	in := map[string]bool{}
	for _, name := range names {
		in[name] = true
	}
	all, _ := h.groups.List(ctx)
	var out []groupMembership
	for _, g := range all {
		out = append(out, groupMembership{Group: g, IsMember: in[g.Name]})
	}
	return out
}

func (h *Handlers) userErrors(ctx context.Context) map[string]string {
	return map[string]string{
		"admin_missing":    "Password is required.",
		"admin_mismatch":   "Passwords do not match.",
		"admin_exists":     "An admin account with this email already exists.",
		"admin_server":     "Server error. Please try again.",
		"delete_email":     "The email did not match, so nothing was deleted.",
		"username_invalid": "Use 2 to 32 lowercase letters, digits, dots, dashes or underscores.",
		"username_taken":   "Someone else has that username.",
		"username_held":    "Someone gave up that username less than 30 days ago. It stays theirs until then.",
		"passkey_failed":   "The email could not be sent. Check the email settings.",
		"reset_failed":     "The password reset email could not be sent. Check the email settings.",
		"weak_password":    fmt.Sprintf("Password does not meet the password rules in Settings (at least %d characters).", h.passwordPolicy(ctx).MinLength),
	}
}

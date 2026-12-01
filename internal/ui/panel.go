package ui

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

const (
	ringSide      = 6
	recoveryCodes = 8
)

var panelMsgs = map[string]string{
	"password":   "Password changed. All other sessions have been signed out.",
	"passkey":    "Passkey added.",
	"asked":      "Request sent. An admin will look at it.",
	"name":       "Name saved.",
	"picture":    "Picture saved.",
	"phone":      "The phone is signed in.",
	"phone_late": "That took too long. Add the phone again.",
}

type ringDash struct {
	Offset string
	On     bool
}

type securityView struct {
	Passkeys  []auth.PasskeyInfo
	TOTP      bool
	Password  bool
	Recovery  int
	Dashes    []ringDash
	Sides     []int
	Headline  string
	Open      string
	Hint      string
	NextLabel string
	NextURL   string
}

// panelUser returns the signed-in user, or redirects and returns nil.
func (h *Handlers) panelUser(w http.ResponseWriter, r *http.Request) (user *queries.User, sessID string) {
	data, sessID, err := h.sessions.Get(r)
	if err != nil || data == nil || data.UserID == "" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return nil, ""
	}
	if step := h.nextStep(r.Context(), data); step != "" {
		http.Redirect(w, r, step, http.StatusFound)
		return nil, ""
	}
	user, err = h.users.GetByID(r.Context(), data.UserID)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return nil, ""
	}
	return user, sessID
}

func (h *Handlers) renderPanel(w http.ResponseWriter, r *http.Request, page string, user *queries.User, data map[string]interface{}) {
	data["Page"] = page
	data["User"] = user
	data["Success"] = panelMsgs[r.URL.Query().Get("success")]
	if code := r.URL.Query().Get("social_err"); code != "" {
		data["Error"] = socialErrMsg(code)
	}
	h.renderCSRF(w, r, page+".html", data)
}

func firstName(u *queries.User) string {
	if words := strings.Fields(u.DisplayName); len(words) > 0 {
		return words[0]
	}
	name, _, _ := strings.Cut(u.Email, "@")
	return name
}

func (h *Handlers) security(ctx context.Context, user *queries.User) securityView {
	v := securityView{TOTP: user.TOTPEnabled, Password: user.PasswordHash != ""}
	v.Passkeys, _ = h.passkeys.ListCredentials(ctx, user.ID)
	if v.TOTP {
		v.Recovery, _ = h.totp.RecoveryCodeCount(ctx, user.ID)
	}
	full := func(on bool) int {
		if on {
			return ringSide
		}
		return 0
	}
	codes := min(ringSide, (v.Recovery*ringSide+recoveryCodes-1)/recoveryCodes)
	open := 0
	v.Sides = []int{full(len(v.Passkeys) > 0), full(v.TOTP), full(v.Password), codes}
	for side, lit := range v.Sides {
		if lit < ringSide {
			open++
		}
		for i := range ringSide {
			at := float64(side*ringSide+i-ringSide/2) + 0.5
			v.Dashes = append(v.Dashes, ringDash{Offset: fmt.Sprintf("%.2f", 0.35-at), On: i < lit})
		}
	}
	v.Headline = []string{"Locked tight.", "Nearly locked tight.", "Half locked.", "Barely locked.", "Not locked."}[open]
	v.Open = []string{"Every side closed.", "One side open.", "Two sides open.", "Three sides open.", "Every side open."}[open]
	switch {
	case len(v.Passkeys) == 0:
		v.Hint, v.NextLabel, v.NextURL = "A passkey would close a side. It is the safest way to sign in.", "Add a passkey", "/register/passkey"
	case !v.TOTP:
		v.Hint, v.NextLabel, v.NextURL = "An authenticator app would close two sides.", "Set up an authenticator", "/profile/totp/enroll"
	case codes < ringSide:
		v.Hint, v.NextLabel, v.NextURL = "New recovery codes would close the ring.", "Get new recovery codes", "/profile/totp/recovery-codes"
	case !v.Password:
		v.Hint = "You sign in without a password."
	default:
		v.Hint = "Nothing to do here."
	}
	return v
}

func (h *Handlers) GetHome(w http.ResponseWriter, r *http.Request) {
	user, sessID := h.panelUser(w, r)
	if user == nil {
		return
	}
	ctx := r.Context()
	open, closed, _ := h.apps.UserApps(ctx, user.ID)
	var apps []queries.App
	for _, a := range open {
		if a.LaunchURL != "" {
			apps = append(apps, a)
		}
	}
	if !h.keyRequestsEnabled(ctx) {
		closed = nil
	}
	sessions, _ := h.sessions.ListUserSessions(ctx, user.ID, sessID)
	data := map[string]interface{}{
		"Name":      firstName(user),
		"Apps":      apps,
		"OtherApps": closed,
		"Requested": h.apps.Requested(ctx, user.ID),
		"Sessions":  sessions,
		"Security":  h.security(ctx, user),
	}
	h.renderPanel(w, r, "home", user, data)
}

func (h *Handlers) GetSecurity(w http.ResponseWriter, r *http.Request) {
	if user, _ := h.panelUser(w, r); user != nil {
		h.renderPanel(w, r, "security", user, map[string]interface{}{"Security": h.security(r.Context(), user)})
	}
}

type linkedAccount struct {
	socialProviderMeta
	ID, Email string
	Last      bool
}

func (h *Handlers) accounts(ctx context.Context, user *queries.User) []linkedAccount {
	linked, _ := h.socialAccounts.ListByUser(ctx, user.ID)
	var out []linkedAccount
	for _, p := range h.enabledSocialProviders(ctx) {
		item := linkedAccount{socialProviderMeta: p}
		for _, l := range linked {
			if l.Provider == p.Name {
				item.ID, item.Email = l.ID, l.ProviderEmail
				item.Last = user.PasswordHash == "" && len(linked) == 1
			}
		}
		out = append(out, item)
	}
	return out
}

func (h *Handlers) GetDevices(w http.ResponseWriter, r *http.Request) {
	user, sessID := h.panelUser(w, r)
	if user == nil {
		return
	}
	sessions, _ := h.sessions.ListUserSessions(r.Context(), user.ID, sessID)
	h.renderPanel(w, r, "devices", user, map[string]interface{}{"Sessions": sessions, "Accounts": h.accounts(r.Context(), user)})
}

func (h *Handlers) GetEditProfile(w http.ResponseWriter, r *http.Request) {
	user, _ := h.panelUser(w, r)
	if user == nil {
		return
	}
	data := map[string]interface{}{}
	if r.URL.Query().Get("avatar_err") != "" {
		data["Error"] = "Gravatar has no picture for " + user.Email + "."
	}
	h.renderPanel(w, r, "edit_profile", user, data)
}

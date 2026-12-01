package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/chr0nzz/gatekeeper/internal/audit"
	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/go-chi/chi/v5"
)

const appAPIVersion = 1

type appSessionKey struct{}

type appSession struct {
	id   string
	user *queries.User
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func apiDone(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func readJSON[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var v T
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&v); err != nil {
		apiError(w, http.StatusBadRequest, "Invalid request.")
		return v, false
	}
	return v, true
}

func (h *Handlers) mountApp(r chi.Router) {
	r.Get("/app/info", h.GetAppInfo)
	r.Get("/app/pair", h.GetAppPair)
	r.Get(appAuthorizePath, h.GetAppAuthorize)
	r.Post(appAuthorizePath, h.PostAppAuthorize)
	r.Get("/app/open", h.GetAppOpen)
	r.Post("/app/open", h.PostAppOpen)
	r.Post("/app/api/token", h.PostAppToken)
	r.Post("/app/api/pair", h.PostAppPair)
	r.Post("/app/api/pair/poll", h.PostAppPairPoll)
	r.Group(func(r chi.Router) {
		r.Use(h.requireApp)
		r.Get("/app/api/state", h.GetAppState)
		r.Post("/app/api/password", h.PostAppPassword)
		r.Post("/app/api/logout", h.PostAppLogout)
		r.Group(func(r chi.Router) {
			r.Use(h.requireAppPassword)
			r.Post("/app/api/name", h.PostAppName)
			r.Post("/app/api/avatar", h.PostAppAvatar)
			r.Post("/app/api/ask", h.PostAppAsk)
			r.Post("/app/api/open", h.PostAppOpenLink)
			r.Post("/app/api/qr", h.PostAppQR)
			r.Post("/app/api/qr/approve", h.PostAppQRApprove)
			r.Post("/app/api/totp/begin", h.PostAppTOTPBegin)
			r.Post("/app/api/totp/confirm", h.PostAppTOTPConfirm)
			r.Post("/app/api/totp/codes", h.PostAppTOTPCodes)
			r.Post("/app/api/totp/remove", h.PostAppTOTPRemove)
			r.Delete("/app/api/passkeys/{id}", h.DeleteAppPasskey)
			r.Delete("/app/api/sessions/{id}", h.DeleteAppSession)
			r.Post("/app/api/sessions/others", h.PostAppSessionsOthers)
			r.Delete("/app/api/accounts/{id}", h.DeleteAppAccount)
		})
	})
}

// requireApp reads the whole request before it looks at the session, so that a request held open cannot outlive it.
func (h *Handlers) requireApp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
		if err != nil {
			apiError(w, http.StatusBadRequest, "Invalid request.")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		data, id, err := h.sessions.GetApp(r)
		if err != nil {
			apiError(w, http.StatusInternalServerError, "Try again later.")
			return
		}
		if data == nil || data.UserID == "" {
			apiError(w, http.StatusUnauthorized, "Signed out.")
			return
		}
		user, err := h.users.GetByID(r.Context(), data.UserID)
		if err != nil {
			apiError(w, http.StatusInternalServerError, "Try again later.")
			return
		}
		if user == nil || user.Disabled {
			h.sessions.RevokeSession(r.Context(), data.UserID, id)
			apiError(w, http.StatusUnauthorized, "Signed out.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), appSessionKey{}, appSession{id, user})))
	})
}

func (h *Handlers) requireAppPassword(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if current(r).user.ForcePasswordChange {
			apiError(w, http.StatusForbidden, "Set a new password first.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func current(r *http.Request) appSession {
	return r.Context().Value(appSessionKey{}).(appSession)
}

func (h *Handlers) GetAppInfo(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	writeJSON(w, http.StatusOK, map[string]any{
		"app":     "gatekeeper",
		"api":     appAPIVersion,
		"url":     h.baseURL,
		"name":    h.settings.Get(ctx, "login_app_name", ""),
		"logo":    h.settings.Get(ctx, "login_logo_url", ""),
		"tagline": h.settings.Get(ctx, "login_tagline", ""),
	})
}

func (h *Handlers) appLimited(w http.ResponseWriter, r *http.Request) bool {
	if h.appLimiter.allow(remoteIP(r)) {
		return false
	}
	apiError(w, http.StatusTooManyRequests, "Too many attempts. Try again later.")
	return true
}

func (h *Handlers) PostAppToken(w http.ResponseWriter, r *http.Request) {
	if h.appLimited(w, r) {
		return
	}
	body, ok := readJSON[struct{ Code, Verifier string }](w, r)
	if !ok {
		return
	}
	userID, from, err := h.appGrants.RedeemCode(r.Context(), body.Code, body.Verifier)
	if err != nil {
		h.appLimiter.record(remoteIP(r))
		apiError(w, http.StatusBadRequest, "The sign-in expired. Try again.")
		return
	}
	h.startApp(w, r, userID, from, "browser")
}

func (h *Handlers) PostAppPair(w http.ResponseWriter, r *http.Request) {
	if h.appLimited(w, r) {
		return
	}
	body, ok := readJSON[struct{ Token string }](w, r)
	if !ok {
		return
	}
	secret, number, err := h.appGrants.Claim(r.Context(), body.Token, auth.DeviceName(r.UserAgent()), remoteIP(r))
	if err != nil {
		h.appLimiter.record(remoteIP(r))
		apiError(w, http.StatusBadRequest, "This code is too old or was used. Make a new one.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": secret, "number": number})
}

// PostAppPairPoll tells the phone whose account it would sign in to, and signs it in only when the phone says yes.
func (h *Handlers) PostAppPairPoll(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSON[struct{ Secret, Answer string }](w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if body.Answer == "no" {
		if err := h.appGrants.Refuse(ctx, body.Secret); err != nil {
			apiError(w, http.StatusInternalServerError, "Try again later.")
			return
		}
		apiDone(w)
		return
	}
	if body.Answer == "yes" {
		userID, from, err := h.appGrants.RedeemPairing(ctx, body.Secret)
		if err != nil {
			apiError(w, http.StatusBadRequest, "The sign-in expired. Try again.")
			return
		}
		h.startApp(w, r, userID, from, "qr")
		return
	}
	status, userID, err := h.appGrants.Answer(ctx, body.Secret)
	if errors.Is(err, auth.ErrGrantInvalid) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "refused"})
		return
	}
	user, userErr := h.users.GetByID(ctx, userID)
	if err != nil || userErr != nil || user == nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	if status != auth.GrantApproved {
		writeJSON(w, http.StatusOK, map[string]string{"status": "waiting"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved", "email": user.Email})
}

type appItem struct {
	Key       string `json:"key"`
	Name      string `json:"name"`
	Icon      string `json:"icon"`
	Requested bool   `json:"requested"`
}

type appDevice struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	IP       string `json:"ip"`
	LastSeen int64  `json:"last_seen"`
	Current  bool   `json:"current"`
}

type appPasskey struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"last_used"`
}

type appAccount struct {
	Provider string `json:"provider"`
	Label    string `json:"label"`
	ID       string `json:"id"`
	Email    string `json:"email"`
	Last     bool   `json:"last"`
}

var nextActions = map[string]string{
	"/register/passkey":            "passkey",
	"/profile/totp/enroll":         "totp",
	"/profile/totp/recovery-codes": "codes",
}

func (h *Handlers) GetAppState(w http.ResponseWriter, r *http.Request) {
	ctx, me := r.Context(), current(r)
	user := me.user
	head := map[string]any{
		"user": map[string]any{
			"id": user.ID, "name": user.DisplayName, "first_name": firstName(user), "email": user.Email, "has_avatar": user.HasAvatar,
		},
		"must_change_password": user.ForcePasswordChange,
		"password_min_length":  h.passwordPolicy(ctx).MinLength,
	}
	if user.ForcePasswordChange {
		head["totp"] = user.TOTPEnabled
		writeJSON(w, http.StatusOK, head)
		return
	}

	open, closed, err := h.apps.UserApps(ctx, user.ID)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	if !h.keyRequestsEnabled(ctx) {
		closed = nil
	}
	requested := h.apps.Requested(ctx, user.ID)
	apps, others := []appItem{}, []appItem{}
	for _, a := range open {
		if a.LaunchURL != "" {
			apps = append(apps, appItem{Key: a.Key, Name: a.Name, Icon: a.IconPath})
		}
	}
	for _, a := range closed {
		others = append(others, appItem{a.Key, a.Name, a.IconPath, requested[a.Key]})
	}

	sessions, _ := h.sessions.ListUserSessions(ctx, user.ID, me.id)
	devices := []appDevice{}
	for _, s := range sessions {
		devices = append(devices, appDevice{s.ID, s.Device, s.IP, s.LastSeen.Unix(), s.Current})
	}

	sec := h.security(ctx, user)
	passkeys := []appPasskey{}
	for _, p := range sec.Passkeys {
		item := appPasskey{ID: p.ID, Name: p.Name, Created: p.CreatedAt}
		if !p.LastUsed.IsZero() {
			item.LastUsed = p.LastUsed.Unix()
		}
		passkeys = append(passkeys, item)
	}
	accounts := []appAccount{}
	for _, a := range h.accounts(ctx, user) {
		accounts = append(accounts, appAccount{a.Name, a.Label, a.ID, a.Email, a.Last})
	}

	head["totp"] = sec.TOTP
	head["apps"], head["others"], head["devices"], head["accounts"] = apps, others, devices, accounts
	head["security"] = map[string]any{
		"passkeys": passkeys, "totp": sec.TOTP, "password": sec.Password, "recovery": sec.Recovery, "recovery_total": recoveryCodes,
		"sides": sec.Sides, "headline": sec.Headline, "open": sec.Open, "hint": sec.Hint,
		"next_label": sec.NextLabel, "next": nextActions[sec.NextURL],
	}
	writeJSON(w, http.StatusOK, head)
}

func (h *Handlers) PostAppLogout(w http.ResponseWriter, r *http.Request) {
	me := current(r)
	if err := h.sessions.RevokeSession(r.Context(), me.user.ID, me.id); err != nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	apiDone(w)
}

func (h *Handlers) PostAppPassword(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSON[struct{ Current, New, Code string }](w, r)
	if !ok {
		return
	}
	me := current(r)
	if msg := h.changePassword(r, me.user, me.id, body.Current, body.New, body.Code); msg != "" {
		apiError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	apiDone(w)
}

func (h *Handlers) PostAppName(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSON[struct{ Name string }](w, r)
	if !ok {
		return
	}
	if err := h.users.SetDisplayName(r.Context(), current(r).user.ID, strings.TrimSpace(body.Name)); err != nil {
		apiError(w, http.StatusInternalServerError, "Could not save the name.")
		return
	}
	apiDone(w)
}

func (h *Handlers) PostAppAvatar(w http.ResponseWriter, r *http.Request) {
	user := current(r).user
	if code := h.fetchAvatar(r.Context(), user); code != "" {
		apiError(w, http.StatusUnprocessableEntity, "Gravatar has no picture for "+user.Email+".")
		return
	}
	apiDone(w)
}

func (h *Handlers) PostAppAsk(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSON[struct{ Key string }](w, r)
	if !ok {
		return
	}
	user := current(r).user
	app := h.askableApp(r, user.ID, body.Key)
	if app == nil {
		apiError(w, http.StatusNotFound, "This app cannot be asked for.")
		return
	}
	if err := h.askForKey(r, user.ID, app); err != nil {
		apiError(w, http.StatusInternalServerError, "Could not send the request.")
		return
	}
	apiDone(w)
}

// appTarget returns the page the app wants to open in the browser, or nothing if it may not.
func (h *Handlers) appTarget(ctx context.Context, userID, kind, id string) string {
	switch kind {
	case "passkey":
		return "/register/passkey"
	case "connect":
		for _, p := range h.enabledSocialProviders(ctx) {
			if p.Name == id {
				return "/auth/social/" + id + "/begin?link=1"
			}
		}
	case "app":
		open, _, err := h.apps.UserApps(ctx, userID)
		if err != nil {
			return ""
		}
		if i := slices.IndexFunc(open, func(a queries.App) bool { return a.Key == id }); i >= 0 {
			return open[i].LaunchURL
		}
	}
	return ""
}

func (h *Handlers) PostAppOpenLink(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSON[struct{ Kind, ID string }](w, r)
	if !ok {
		return
	}
	me := current(r)
	to := h.appTarget(r.Context(), me.user.ID, body.Kind, body.ID)
	if to == "" {
		apiError(w, http.StatusNotFound, "This cannot be opened.")
		return
	}
	token, err := h.handoff.Create(r.Context(), me.user.ID, me.id, appOpenHost+to)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"url": h.baseURL + "/app/open?" + url.Values{"token": {token}, "to": {to}}.Encode(),
	})
}

func (h *Handlers) pendingQR(r *http.Request, id string) *queries.QRToken {
	tok, err := h.qrTokens.Get(r.Context(), id)
	if err != nil || tok == nil || time.Now().Unix() > tok.ExpiresAt || tok.Status != "pending" {
		return nil
	}
	return tok
}

const qrTooOld = "This code is too old or was used. Get a new one on the other screen."

func (h *Handlers) PostAppQR(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSON[struct{ Token string }](w, r)
	if !ok {
		return
	}
	tok := h.pendingQR(r, body.Token)
	if tok == nil {
		apiError(w, http.StatusNotFound, qrTooOld)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"device": tok.Device, "ip": tok.IP})
}

func (h *Handlers) PostAppQRApprove(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSON[struct{ Token string }](w, r)
	if !ok {
		return
	}
	if h.pendingQR(r, body.Token) == nil {
		apiError(w, http.StatusNotFound, qrTooOld)
		return
	}
	me := current(r)
	if err := h.qrTokens.Approve(r.Context(), body.Token, me.user.ID, me.id); err != nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	h.auditLog.Log(r.Context(), "login.qr_approved", me.user.ID, "", r.RemoteAddr, "")
	apiDone(w)
}

func (h *Handlers) PostAppTOTPBegin(w http.ResponseWriter, r *http.Request) {
	user := current(r).user
	if user.TOTPEnabled {
		apiError(w, http.StatusConflict, "Your authenticator is already on.")
		return
	}
	key, err := auth.GenerateSecret(h.issuer, user.Email)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": key.Secret(), "uri": key.URL()})
}

func (h *Handlers) PostAppTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	body, ok := readJSON[struct{ Secret, Code string }](w, r)
	if !ok {
		return
	}
	user := current(r).user
	if user.TOTPEnabled {
		apiError(w, http.StatusConflict, "Your authenticator is already on.")
		return
	}
	codes, err := h.totp.ConfirmEnrollment(r.Context(), user.ID, body.Secret, strings.TrimSpace(body.Code))
	if err != nil {
		apiError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	h.trustedDevices.RevokeAll(r.Context(), user.ID)
	h.auditLog.Log(r.Context(), audit.EventTOTPEnrolled, user.ID, "", r.RemoteAddr, "")
	writeJSON(w, http.StatusOK, map[string][]string{"codes": codes})
}

// checkAppCode reports whether the authenticator code in the request is right, and answers if it is not.
func (h *Handlers) checkAppCode(w http.ResponseWriter, r *http.Request, detail string) bool {
	body, ok := readJSON[struct{ Code string }](w, r)
	if !ok {
		return false
	}
	user := current(r).user
	if err := h.totp.Validate(r.Context(), user.ID, strings.TrimSpace(body.Code)); err != nil {
		h.auditLog.Log(r.Context(), audit.EventTOTPFailed, user.ID, "", r.RemoteAddr, detail)
		apiError(w, http.StatusUnprocessableEntity, err.Error())
		return false
	}
	return true
}

func (h *Handlers) PostAppTOTPCodes(w http.ResponseWriter, r *http.Request) {
	if !h.checkAppCode(w, r, "new recovery codes") {
		return
	}
	user := current(r).user
	codes, err := h.totp.NewRecoveryCodes(r.Context(), user.ID)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "Could not create recovery codes.")
		return
	}
	h.auditLog.Log(r.Context(), audit.EventTOTPNewCodes, user.ID, "", r.RemoteAddr, "")
	writeJSON(w, http.StatusOK, map[string][]string{"codes": codes})
}

func (h *Handlers) PostAppTOTPRemove(w http.ResponseWriter, r *http.Request) {
	if !h.checkAppCode(w, r, "remove authenticator") {
		return
	}
	user := current(r).user
	if err := h.totp.Revoke(r.Context(), user.ID); err != nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	h.auditLog.Log(r.Context(), audit.EventTOTPRevoked, user.ID, "", r.RemoteAddr, "self")
	apiDone(w)
}

func (h *Handlers) DeleteAppPasskey(w http.ResponseWriter, r *http.Request) {
	user := current(r).user
	if err := h.passkeys.DeleteCredential(r.Context(), user.ID, chi.URLParam(r, "id")); err != nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	h.auditLog.Log(r.Context(), audit.EventPasskeyRevoked, user.ID, "", r.RemoteAddr, "")
	apiDone(w)
}

func (h *Handlers) DeleteAppSession(w http.ResponseWriter, r *http.Request) {
	me, id := current(r), chi.URLParam(r, "id")
	if id == me.id {
		apiError(w, http.StatusUnprocessableEntity, "Use Sign out for this device.")
		return
	}
	if err := h.sessions.RevokeSession(r.Context(), me.user.ID, id); err != nil {
		apiError(w, http.StatusInternalServerError, "Try again later.")
		return
	}
	h.auditLog.Log(r.Context(), audit.EventSessionRevoked, me.user.ID, "", r.RemoteAddr, "")
	apiDone(w)
}

func (h *Handlers) PostAppSessionsOthers(w http.ResponseWriter, r *http.Request) {
	me := current(r)
	if err := h.revokeUserAccess(r.Context(), me.user.ID, me.id); err != nil {
		apiError(w, http.StatusInternalServerError, "The other devices could not be signed out. Try again.")
		return
	}
	h.auditLog.Log(r.Context(), audit.EventSessionRevoked, me.user.ID, "", r.RemoteAddr, "")
	apiDone(w)
}

func (h *Handlers) DeleteAppAccount(w http.ResponseWriter, r *http.Request) {
	user, id := current(r).user, chi.URLParam(r, "id")
	if user.PasswordHash == "" && h.socialAccounts.CountByUser(r.Context(), user.ID) <= 1 {
		apiError(w, http.StatusUnprocessableEntity, "This is your only way in.")
		return
	}
	if removed, _ := h.socialAccounts.Delete(r.Context(), user.ID, id); removed {
		h.auditLog.Log(r.Context(), "social.unlinked", user.ID, "", r.RemoteAddr, id)
	}
	apiDone(w)
}

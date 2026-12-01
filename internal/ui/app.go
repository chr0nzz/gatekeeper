package ui

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/chr0nzz/gatekeeper/internal/auth"
)

const (
	appCallback      = "dev.xyzlab.gatekeeper://signed-in"
	appAuthorizePath = "/app/authorize"
	appOpenHost      = "app-open:"
)

var (
	challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	statePattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

func fromApp(redirectURI string) bool {
	return strings.HasPrefix(redirectURI, appAuthorizePath+"?")
}

const appFlowCookie = "__Host-gk_app"

func setAppFlow(w http.ResponseWriter, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: appFlowCookie, Value: "1", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

// inAppFlow reports whether this browser is signing in to the app, where no account may be made.
func inAppFlow(r *http.Request) bool {
	_, err := r.Cookie(appFlowCookie)
	return err == nil
}

func appAuthorizeURL(challenge, state string) string {
	return appAuthorizePath + "?" + url.Values{"challenge": {challenge}, "state": {state}}.Encode()
}

// appRequest returns the sign-in the app asked for, and the signed-in person, or answers the request itself.
func (h *Handlers) appRequest(w http.ResponseWriter, r *http.Request) (challenge, state, sessID string, data *auth.SessionData) {
	challenge, state = r.FormValue("challenge"), r.FormValue("state")
	if !challengePattern.MatchString(challenge) || !statePattern.MatchString(state) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return "", "", "", nil
	}
	data, sessID, _ = h.sessions.Get(r)
	setAppFlow(w, 600)
	if h.nextStep(r.Context(), data) != "" {
		http.Redirect(w, r, "/login?redirect_uri="+url.QueryEscape(appAuthorizeURL(challenge, state)), http.StatusSeeOther)
		return "", "", "", nil
	}
	return challenge, state, sessID, data
}

func (h *Handlers) GetAppAuthorize(w http.ResponseWriter, r *http.Request) {
	challenge, state, _, data := h.appRequest(w, r)
	if data == nil {
		return
	}
	user, err := h.users.GetByID(r.Context(), data.UserID)
	if err != nil || user == nil {
		http.Error(w, "user not found", http.StatusInternalServerError)
		return
	}
	h.renderCSRF(w, r, "app_approve.html", map[string]interface{}{"Challenge": challenge, "State": state, "Email": user.Email})
}

func (h *Handlers) PostAppAuthorize(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	challenge, state, sessID, data := h.appRequest(w, r)
	if data == nil {
		return
	}
	answer := url.Values{"state": {state}}
	switch r.FormValue("answer") {
	case "yes":
		code, err := h.appGrants.CreateCode(r.Context(), data.UserID, sessID, challenge)
		if err != nil {
			http.Error(w, "could not sign in to the app", http.StatusInternalServerError)
			return
		}
		answer.Set("code", code)
	case "switch":
		h.sessions.Destroy(w, r, sessID)
		http.Redirect(w, r, "/login?redirect_uri="+url.QueryEscape(appAuthorizeURL(challenge, state)), http.StatusSeeOther)
		return
	default:
		answer.Set("error", "denied")
	}
	setAppFlow(w, -1)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, appCallback+"?"+answer.Encode(), http.StatusSeeOther)
}

// GetAppPair is where a phone camera lands when it scans a pairing code outside the app.
func (h *Handlers) GetAppPair(w http.ResponseWriter, r *http.Request) {
	h.renderCSRF(w, r, "app_pair.html", nil)
}

func (h *Handlers) PostAddPhone(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	data, sessID, _ := h.sessions.Get(r)
	if data == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	token, err := h.appGrants.CreatePairing(r.Context(), data.UserID, sessID)
	if err != nil {
		http.Error(w, "could not make a code", http.StatusInternalServerError)
		return
	}
	png, err := auth.QRPNG(h.baseURL+"/app/pair#"+token, 240)
	if err != nil {
		http.Error(w, "could not make a code", http.StatusInternalServerError)
		return
	}
	h.renderCSRF(w, r, "add_phone.html", map[string]interface{}{"Token": token, "QR": base64.StdEncoding.EncodeToString(png)})
}

func (h *Handlers) PostAddPhoneStatus(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	_, sessID, _ := h.sessions.Get(r)
	grant, err := h.appGrants.Pairing(r.Context(), r.FormValue("token"), sessID)
	switch {
	case errors.Is(err, auth.ErrGrantInvalid):
		writeJSON(w, http.StatusOK, map[string]string{"status": "expired"})
	case err != nil:
		http.Error(w, "could not check the code", http.StatusInternalServerError)
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": grant.Status, "number": grant.Number, "device": grant.Device, "ip": grant.IP})
	}
}

func (h *Handlers) PostAddPhoneAnswer(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	_, sessID, _ := h.sessions.Get(r)
	token := r.FormValue("token")
	if r.FormValue("answer") != "yes" {
		h.appGrants.Cancel(r.Context(), token, sessID)
		http.Redirect(w, r, "/devices", http.StatusSeeOther)
		return
	}
	if err := h.appGrants.Approve(r.Context(), token, sessID); err != nil {
		http.Redirect(w, r, "/devices?success=phone_late", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/devices?success=phone", http.StatusSeeOther)
}

func (h *Handlers) GetAppOpen(w http.ResponseWriter, r *http.Request) {
	token, to := r.URL.Query().Get("token"), r.URL.Query().Get("to")
	userID, err := h.handoff.Peek(r.Context(), token, appOpenHost+to)
	if err != nil {
		h.renderCSRF(w, r, "app_open_expired.html", nil)
		return
	}
	data, _, _ := h.sessions.Get(r)
	signedIn := h.nextStep(r.Context(), data) == ""
	if signedIn && data.UserID == userID {
		if _, _, err := h.handoff.Redeem(r.Context(), token, appOpenHost+to); err != nil {
			h.renderCSRF(w, r, "app_open_expired.html", nil)
			return
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	user, err := h.users.GetByID(r.Context(), userID)
	if err != nil || user == nil {
		h.renderCSRF(w, r, "app_open_expired.html", nil)
		return
	}
	page := map[string]interface{}{"Token": token, "To": to, "Email": user.Email}
	if signedIn {
		if other, _ := h.users.GetByID(r.Context(), data.UserID); other != nil {
			page["Other"] = other.Email
		}
	}
	h.renderCSRF(w, r, "app_open.html", page)
}

func (h *Handlers) PostAppOpen(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	to := r.FormValue("to")
	userID, from, err := h.handoff.Redeem(r.Context(), r.FormValue("token"), appOpenHost+to)
	if err != nil {
		h.renderCSRF(w, r, "app_open_expired.html", nil)
		return
	}
	old, oldID, _ := h.sessions.Get(r)
	if _, err := h.sessions.CreateFrom(w, r, auth.SessionData{UserID: userID}, from); errors.Is(err, auth.ErrParentEnded) {
		h.renderCSRF(w, r, "app_open_expired.html", nil)
		return
	} else if err != nil {
		slog.Error("open from app failed", "user_id", userID, "err", err)
		http.Error(w, "could not sign in", http.StatusInternalServerError)
		return
	}
	if old != nil {
		h.sessions.RevokeSession(r.Context(), old.UserID, oldID)
	}
	h.auditLog.Log(r.Context(), "login.app_browser", userID, "", r.RemoteAddr, "")
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// startApp signs the app in and answers with its token.
func (h *Handlers) startApp(w http.ResponseWriter, r *http.Request, userID string, from auth.Parent, how string) {
	token, err := h.sessions.CreateApp(r, userID, from)
	if errors.Is(err, auth.ErrParentEnded) {
		apiError(w, http.StatusBadRequest, "The sign-in expired. Try again.")
		return
	}
	if err != nil {
		slog.Error("app sign-in failed", "user_id", userID, "err", err)
		apiError(w, http.StatusInternalServerError, "Could not sign in. Try again.")
		return
	}
	h.auditLog.Log(r.Context(), "login.app", userID, "", r.RemoteAddr, how)
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved", "token": token})
}

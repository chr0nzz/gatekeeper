package ui

import (
	"context"
	"net/http"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

func (h *Handlers) keyRequestsEnabled(ctx context.Context) bool {
	return h.settings.Get(ctx, "key_requests_enabled", "1") == "1"
}

func (h *Handlers) renderDenied(w http.ResponseWriter, r *http.Request, clientID string) {
	data := map[string]interface{}{"AppName": clientID}
	if app, err := h.apps.Get(r.Context(), "oidc:"+clientID); err == nil {
		data["AppName"] = app.Name
		if h.keyRequestsEnabled(r.Context()) && !app.Hidden {
			data["AskKey"] = app.Key
		}
	}
	h.renderCSRF(w, r, "access_denied.html", data)
}

func (h *Handlers) askableApp(r *http.Request, userID, key string) *queries.App {
	if !h.keyRequestsEnabled(r.Context()) {
		return nil
	}
	_, closed, err := h.apps.UserApps(r.Context(), userID)
	if err != nil {
		return nil
	}
	for i := range closed {
		if closed[i].Key == key {
			return &closed[i]
		}
	}
	return nil
}

func (h *Handlers) GetAskForKey(w http.ResponseWriter, r *http.Request) {
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !r.URL.Query().Has("key") {
		h.renderAskList(w, r)
		return
	}
	app := h.askableApp(r, data.UserID, r.URL.Query().Get("key"))
	if app == nil {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	h.renderCSRF(w, r, "access_denied.html", map[string]interface{}{
		"AppName": app.Name, "AskKey": app.Key, "Asked": h.apps.Requested(r.Context(), data.UserID)[app.Key],
	})
}

func (h *Handlers) PostAskForKey(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	data, _, err := h.sessions.Get(r)
	if err != nil || data == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	app := h.askableApp(r, data.UserID, r.FormValue("key"))
	if app == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err := h.askForKey(r, data.UserID, app); err != nil {
		http.Error(w, "Could not send the request", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/?success=asked", http.StatusSeeOther)
}

func (h *Handlers) askForKey(r *http.Request, userID string, app *queries.App) error {
	added, err := h.apps.RequestKey(r.Context(), userID, app.Key)
	if err == nil && added {
		h.auditLog.Log(r.Context(), "key.requested", userID, "", r.RemoteAddr, app.Name)
	}
	return err
}

func (h *Handlers) renderAskList(w http.ResponseWriter, r *http.Request) {
	user, _ := h.panelUser(w, r)
	if user == nil {
		return
	}
	_, closed, _ := h.apps.UserApps(r.Context(), user.ID)
	if len(closed) == 0 || !h.keyRequestsEnabled(r.Context()) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	h.renderPanel(w, r, "ask", user, map[string]interface{}{
		"OtherApps": closed, "Requested": h.apps.Requested(r.Context(), user.ID),
	})
}

package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/chr0nzz/gatekeeper/internal/appicon"
	"github.com/chr0nzz/gatekeeper/internal/auth"
	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/go-chi/chi/v5"
)

type keySlot struct {
	AppKey string
	App    queries.App
	State  string
	LastAt int64
	Used   bool
}

type appHolder struct {
	User queries.User
	Name string
	Slot keySlot
}

func (h *Handlers) appURL(key, tab string) string {
	out := h.adminBase + "/apps/view?key=" + url.QueryEscape(key)
	if tab != "" {
		out += "&tab=" + tab
	}
	return out
}

func (h *Handlers) redirectToApps(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, h.adminBase+"/apps", http.StatusFound)
}

func (h *Handlers) GetApps(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	apps, err := h.apps.List(ctx)
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	members, _ := h.apps.Members(ctx)
	requests, _ := h.apps.Requests(ctx)
	type appTile struct {
		queries.App
		People int
	}
	var tiles []appTile
	open, empty := 0, ""
	for _, a := range apps {
		tile := appTile{App: a, People: len(members[a.PolicyID])}
		if a.PolicyID == "" {
			open++
		} else if tile.People == 0 && empty == "" {
			empty = a.Name
		}
		tiles = append(tiles, tile)
	}
	messages := map[string]string{
		"deleted":  "App removed. A forward-auth app comes back when someone opens it again.",
		"given":    "Key given.",
		"declined": "Request declined.",
	}
	h.render(w, r, "admin_apps.html", map[string]interface{}{
		"Apps":      tiles,
		"CountText": plural(len(apps), "app"),
		"OpenCount": open,
		"Empty":     empty,
		"Requests":  requests,
		"Success":   messages[r.URL.Query().Get("ok")],
	})
}

func (h *Handlers) GetNewApp(w http.ResponseWriter, r *http.Request) {
	h.renderNewApp(w, r, "")
}

func (h *Handlers) renderNewApp(w http.ResponseWriter, r *http.Request, errMsg string) {
	policies, _ := h.policies.List(r.Context())
	secret, _ := auth.RandomTokenExport(32)
	h.render(w, r, "admin_app_new.html", map[string]interface{}{
		"Policies": policies, "Error": errMsg, "Secret": secret, "BaseURL": h.baseURL,
		"Name": r.FormValue("name"), "ClientID": r.FormValue("client_id"), "RedirectURIs": r.FormValue("redirect_uris"),
	})
}

func splitLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func (h *Handlers) PostCreateClient(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	name := strings.TrimSpace(r.FormValue("name"))
	if clientID == "" || name == "" {
		h.renderNewApp(w, r, "A name and a client ID are required.")
		return
	}
	if _, err := h.apps.Get(ctx, "oidc:"+clientID); err == nil {
		h.renderNewApp(w, r, "Another app already uses that client ID.")
		return
	}
	policyID := strings.TrimSpace(r.FormValue("policy_id"))
	if policyID != "" {
		if pol, err := h.policies.GetByID(ctx, policyID); err != nil || pol == nil {
			h.renderNewApp(w, r, "That rule does not exist.")
			return
		}
	}
	err := h.oidcStorage.CreateClient(ctx, clientID, strings.TrimSpace(r.FormValue("client_secret")), name,
		strings.TrimSpace(r.FormValue("icon_url")), strings.TrimSpace(r.FormValue("credentials_scopes")), splitLines(r.FormValue("redirect_uris")))
	if err != nil {
		h.renderNewApp(w, r, "The app could not be added.")
		return
	}
	if policyID != "" {
		h.apps.SetPolicy(ctx, "oidc:"+clientID, policyID)
	}
	h.auditLog.Log(ctx, "client.created", "", h.adminIDFromRequest(r), r.RemoteAddr, clientID)
	http.Redirect(w, r, h.appURL("oidc:"+clientID, "")+"&ok=created", http.StatusFound)
}

func (h *Handlers) GetApp(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	app, err := h.apps.Get(ctx, r.URL.Query().Get("key"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	apps := []queries.App{*app}
	users, _ := h.users.List(ctx)
	members, _ := h.apps.Members(ctx)
	last, _ := h.apps.LastAccess(ctx)
	policies, _ := h.policies.List(ctx)
	var holders []appHolder
	keys := 0
	for _, u := range users {
		if u.PendingApproval {
			continue
		}
		slot := userSlots(u.ID, apps, members, last)[0]
		if slot.State != "none" {
			keys++
		}
		holders = append(holders, appHolder{User: u, Name: personName(u), Slot: slot})
	}
	tab := r.URL.Query().Get("tab")
	tabs := map[string]bool{"people": true, "setup": true}
	data := map[string]interface{}{
		"App": app, "Holders": holders, "Keys": keys, "People": len(holders), "Policies": policies, "BaseURL": h.baseURL,
		"Success": map[string]string{"saved": "Saved.", "created": "App added. Copy the address below into the app."}[r.URL.Query().Get("ok")],
		"Error": map[string]string{
			"icon_fetch": "Saved, but the icon could not be downloaded. Upload it instead if it is on your own network.",
			"icon_type":  "Saved, but that file is not an image.",
			"icon_big":   "Saved, but the icon is larger than 512 KB.",
		}[r.URL.Query().Get("err")],
	}
	if app.Kind == "oidc" {
		tabs["claims"], tabs["machine"] = true, true
		var scopes, uris, usernameClaim string
		h.db.QueryRowContext(ctx, `SELECT redirect_uris, credentials_scopes, username_claim FROM oidc_clients WHERE client_id=?`, app.ID).Scan(&uris, &scopes, &usernameClaim)
		var list []string
		json.Unmarshal([]byte(uris), &list)
		claims, _ := h.claims.List(ctx, app.ID)
		data["RedirectURIs"], data["Scopes"], data["Claims"], data["UsernameClaim"] = strings.Join(list, "\n"), scopes, claims, usernameClaim
	}
	if !tabs[tab] {
		tab = "main"
	}
	data["Tab"] = tab
	h.render(w, r, "admin_app.html", data)
}

func (h *Handlers) saveIcon(r *http.Request, app *queries.App) string {
	ctx := r.Context()
	code := func(err error) string {
		switch {
		case errors.Is(err, appicon.ErrNotImage):
			return "icon_type"
		case errors.Is(err, appicon.ErrTooBig):
			return "icon_big"
		}
		return "icon_fetch"
	}
	if file, _, err := r.FormFile("icon_file"); err == nil {
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, appicon.MaxBytes+1))
		if err != nil {
			return "icon_fetch"
		}
		mime, err := appicon.Check(data)
		if err != nil {
			return code(err)
		}
		h.apps.SetIcon(ctx, app.Key, "", data, mime)
		return ""
	}
	iconURL := strings.TrimSpace(r.FormValue("icon_url"))
	switch {
	case r.FormValue("remove_icon") == "1", iconURL == "" && app.IconURL != "":
		h.apps.SetIcon(ctx, app.Key, "", nil, "")
	case iconURL != "" && (iconURL != app.IconURL || !app.HasIcon):
		data, mime, err := appicon.Fetch(ctx, iconURL)
		if err != nil {
			return code(err)
		}
		h.apps.SetIcon(ctx, app.Key, iconURL, data, mime)
	}
	return ""
}

func (h *Handlers) PostAppEdit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4*appicon.MaxBytes)
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	key := r.FormValue("key")
	app, err := h.apps.Get(ctx, key)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = app.Name
	}
	hidden := app.Hidden
	if policyID, sent := r.Form["policy_id"]; sent {
		if err := h.apps.SetPolicy(ctx, key, policyID[0]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hidden = r.FormValue("hidden") == "1"
	}
	if err := h.apps.Update(ctx, key, name, hidden); err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	if _, sent := r.Form["redirect_uris"]; sent && app.Kind == "oidc" {
		var scopes string
		h.db.QueryRowContext(ctx, `SELECT credentials_scopes FROM oidc_clients WHERE client_id=?`, app.ID).Scan(&scopes)
		if err := h.oidcStorage.UpdateClient(ctx, app.ID, name, strings.TrimSpace(r.FormValue("client_secret")), scopes, splitLines(r.FormValue("redirect_uris"))); err != nil {
			http.Error(w, "DB error", http.StatusInternalServerError)
			return
		}
		if claim := r.FormValue("username_claim"); claim == "email" || claim == "username" {
			h.db.ExecContext(ctx, `UPDATE oidc_clients SET username_claim=? WHERE client_id=?`, claim, app.ID)
		}
	}
	result := "&ok=saved"
	if problem := h.saveIcon(r, app); problem != "" {
		result = "&err=" + problem
	}
	h.enforcePolicies(ctx)
	h.auditLog.Log(ctx, "app.updated", "", h.adminIDFromRequest(r), r.RemoteAddr, name)
	http.Redirect(w, r, h.appURL(key, "")+result, http.StatusSeeOther)
}

func (h *Handlers) PostAppMachine(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	app, err := h.apps.Get(r.Context(), r.FormValue("key"))
	if err != nil || app.Kind != "oidc" {
		http.NotFound(w, r)
		return
	}
	scopes := strings.Join(strings.Fields(r.FormValue("credentials_scopes")), " ")
	h.db.ExecContext(r.Context(), `UPDATE oidc_clients SET credentials_scopes=? WHERE client_id=?`, scopes, app.ID)
	h.auditLog.Log(r.Context(), "client.updated", "", h.adminIDFromRequest(r), r.RemoteAddr, app.ID)
	http.Redirect(w, r, h.appURL(app.Key, "machine")+"&ok=saved", http.StatusSeeOther)
}

func (h *Handlers) PostAppDelete(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	app, err := h.apps.Get(r.Context(), r.FormValue("key"))
	if err != nil || app.Kind != "forward" {
		http.NotFound(w, r)
		return
	}
	if err := h.apps.DeleteForward(r.Context(), app.ID); err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), "app.deleted", "", h.adminIDFromRequest(r), r.RemoteAddr, app.Host)
	http.Redirect(w, r, h.adminBase+"/apps?ok=deleted", http.StatusSeeOther)
}

func (h *Handlers) setKey(r *http.Request, key, userID string, give bool, mode string) error {
	app, err := h.apps.Get(r.Context(), key)
	if err != nil {
		return err
	}
	if err := h.apps.SetKey(r.Context(), key, userID, give, mode); err != nil {
		return err
	}
	event := "key.given"
	if !give {
		event = "key.taken"
		h.enforcePolicies(r.Context())
	}
	h.auditLog.Log(r.Context(), event, userID, h.adminIDFromRequest(r), r.RemoteAddr, app.Name)
	return nil
}

func (h *Handlers) PostAppKey(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	err := h.setKey(r, r.FormValue("key"), r.FormValue("user_id"), r.FormValue("give") == "1", r.FormValue("mode"))
	var shared *queries.SharedRuleError
	answer := map[string]interface{}{"ok": err == nil}
	status := http.StatusOK
	switch {
	case err == nil:
	case errors.As(err, &shared):
		status = http.StatusConflict
		answer["shared"] = shared.Apps
	case errors.Is(err, queries.ErrAppOpen):
		status = http.StatusConflict
		answer["open"] = true
	case errors.Is(err, queries.ErrAppNotFound):
		status = http.StatusNotFound
	default:
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(answer)
}

func (h *Handlers) PostRequestApprove(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	userID, key, err := h.apps.GetRequest(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		http.Redirect(w, r, h.adminBase+"/apps", http.StatusSeeOther)
		return
	}
	mode := "own"
	if r.FormValue("mode") == "all" {
		mode = "all"
	}
	if err := h.setKey(r, key, userID, true, mode); err != nil {
		http.Error(w, "Could not give the key", http.StatusInternalServerError)
		return
	}
	h.apps.DeleteRequest(r.Context(), chi.URLParam(r, "id"))
	http.Redirect(w, r, h.adminBase+"/apps?ok=given", http.StatusSeeOther)
}

func (h *Handlers) PostRequestDecline(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	userID, key, err := h.apps.DeleteRequest(r.Context(), chi.URLParam(r, "id"))
	if err == nil {
		h.auditLog.Log(r.Context(), "key.request_declined", userID, h.adminIDFromRequest(r), r.RemoteAddr, key)
	}
	http.Redirect(w, r, h.adminBase+"/apps?ok=declined", http.StatusSeeOther)
}

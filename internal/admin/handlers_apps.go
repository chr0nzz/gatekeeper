package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/go-chi/chi/v5"
)

type keySlot struct {
	AppKey string
	State  string
	LastAt int64
}

type keyRow struct {
	User  queries.User
	Slots []keySlot
}

func (h *Handlers) GetApps(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	apps, err := h.apps.List(ctx)
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	users, _ := h.users.List(ctx)
	members, _ := h.apps.Members(ctx)
	last, _ := h.apps.LastAccess(ctx)
	policies, _ := h.policies.List(ctx)
	requests, _ := h.apps.Requests(ctx)

	var rows []keyRow
	for _, u := range users {
		if u.PendingApproval {
			continue
		}
		row := keyRow{User: u}
		for _, a := range apps {
			slot := keySlot{AppKey: a.Key, State: "none", LastAt: last[u.ID][a.Key]}
			if a.PolicyID == "" {
				slot.State = "open"
			} else if members[a.PolicyID][u.ID] {
				slot.State = "key"
			}
			row.Slots = append(row.Slots, slot)
		}
		rows = append(rows, row)
	}
	messages := map[string]string{
		"saved":    "App saved.",
		"deleted":  "App removed. It comes back the next time someone opens it.",
		"given":    "Key given.",
		"declined": "Request declined.",
	}
	h.render(w, r, "admin_apps.html", map[string]interface{}{
		"Apps":     apps,
		"Rows":     rows,
		"Policies": policies,
		"Requests": requests,
		"Success":  messages[r.URL.Query().Get("ok")],
	})
}

func (h *Handlers) PostAppEdit(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	key := r.FormValue("key")
	app, err := h.apps.Get(r.Context(), key)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = app.Name
	}
	if err := h.apps.SetPolicy(r.Context(), key, r.FormValue("policy_id")); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.apps.Update(r.Context(), key, name, r.FormValue("hidden") == "1"); err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	h.enforcePolicies(r.Context())
	h.auditLog.Log(r.Context(), "app.updated", "", h.adminIDFromRequest(r), r.RemoteAddr, name)
	http.Redirect(w, r, h.adminBase+"/apps?ok=saved", http.StatusSeeOther)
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

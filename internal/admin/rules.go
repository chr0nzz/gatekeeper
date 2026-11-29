package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/go-chi/chi/v5"
)

type ruleCard struct {
	queries.Policy
	Apps   []queries.App
	SignIn string
}

func (h *Handlers) GetPolicies(w http.ResponseWriter, r *http.Request) {
	h.renderRules(w, r, "", "")
}

func (h *Handlers) GetPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if pol, err := h.policies.GetByID(r.Context(), id); err != nil || pol == nil {
		http.NotFound(w, r)
		return
	}
	h.renderRules(w, r, id, "")
}

func (h *Handlers) renderRules(w http.ResponseWriter, r *http.Request, selected, errMsg string) {
	ctx := r.Context()
	policies, err := h.policies.List(ctx)
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	apps, _ := h.apps.List(ctx)
	byRule := map[string][]queries.App{}
	for _, a := range apps {
		byRule[a.PolicyID] = append(byRule[a.PolicyID], a)
	}
	if selected == "" && len(policies) > 0 {
		selected = policies[0].ID
	}
	var cards []ruleCard
	var current *ruleCard
	for _, p := range policies {
		card := ruleCard{Policy: p, Apps: byRule[p.ID]}
		h.db.QueryRowContext(ctx, `SELECT inject_username FROM policies WHERE id=?`, p.ID).Scan(&card.SignIn)
		cards = append(cards, card)
		if p.ID == selected {
			copied := card
			current = &copied
		}
	}
	if r.URL.Query().Get("err") == "in_use" {
		errMsg = "An app still uses this rule. Change the app first."
	}
	data := map[string]interface{}{"Rules": cards, "Current": current, "Error": errMsg}
	if current != nil {
		members, _ := h.policies.GetMembers(ctx, current.ID)
		in := map[string]bool{}
		for _, m := range members {
			in[m.ID] = true
		}
		var others []queries.User
		users, _ := h.users.List(ctx)
		for _, u := range users {
			if !in[u.ID] && !u.PendingApproval {
				others = append(others, u)
			}
		}
		var names []string
		for _, a := range current.Apps {
			names = append(names, a.Name)
		}
		switch {
		case len(names) == 0:
			data["Opens"] = "opens nothing yet."
		case len(names) <= 3:
			data["Opens"] = "opens " + joinNames(names) + "."
		default:
			data["Opens"] = "opens " + plural(len(names), "app") + "."
		}
		data["Members"], data["Others"] = members, others
		data["Address"] = "http://gatekeeper:8282/auth/verify?policy=" + url.QueryEscape(current.Name)
	}
	h.render(w, r, "admin_policies.html", data)
}

func (h *Handlers) PostCreatePolicy(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		h.renderRules(w, r, "", "A rule needs a name.")
		return
	}
	if existing, _ := h.policies.GetByName(r.Context(), name); existing != nil {
		h.renderRules(w, r, existing.ID, "There is already a rule with that name.")
		return
	}
	if err := h.policies.Create(r.Context(), name, strings.TrimSpace(r.FormValue("description"))); err != nil {
		h.renderRules(w, r, "", "The rule could not be made.")
		return
	}
	h.auditLog.Log(r.Context(), "policy.created", "", h.adminIDFromRequest(r), r.RemoteAddr, name)
	if pol, _ := h.policies.GetByName(r.Context(), name); pol != nil {
		http.Redirect(w, r, h.adminBase+"/policies/"+pol.ID, http.StatusFound)
		return
	}
	http.Redirect(w, r, h.adminBase+"/policies", http.StatusFound)
}

func (h *Handlers) PostDeletePolicy(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	pol, _ := h.policies.GetByID(r.Context(), id)
	if pol == nil {
		http.Redirect(w, r, h.adminBase+"/policies", http.StatusFound)
		return
	}
	err := h.policies.Delete(r.Context(), id)
	if errors.Is(err, queries.ErrPolicyInUse) {
		http.Redirect(w, r, h.adminBase+"/policies/"+id+"?err=in_use", http.StatusSeeOther)
		return
	}
	if err != nil {
		http.Error(w, "DB error", http.StatusInternalServerError)
		return
	}
	h.auditLog.Log(r.Context(), "policy.deleted", "", h.adminIDFromRequest(r), r.RemoteAddr, pol.Name)
	http.Redirect(w, r, h.adminBase+"/policies", http.StatusFound)
}

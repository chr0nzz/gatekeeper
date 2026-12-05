package admin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/chr0nzz/gatekeeper/internal/appicon"
)

type guideAdded struct {
	Existing bool   `json:"existing,omitempty"`
	Name     string `json:"name"`
	ClientID string `json:"client_id"`
	Secret   string `json:"secret,omitempty"`
	Rule     string `json:"rule"`
	AppURL   string `json:"app_url"`
	Icon     string `json:"icon,omitempty"`
	Warning  string `json:"warning,omitempty"`
}

func guideByKey(key string) (appGuide, bool) {
	for _, g := range appGuides {
		if g.Key == key {
			return g, true
		}
	}
	return appGuide{}, false
}

func guideOrigin(raw string) (string, bool) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	return u.Scheme + "://" + u.Host, true
}

func (h *Handlers) GetGuideIcon(w http.ResponseWriter, r *http.Request) {
	data, mime, err := appicon.Fetch(r.Context(), r.URL.Query().Get("url"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	appicon.Serve(w, r, data, mime)
}

func (h *Handlers) PostGuideAdd(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4*appicon.MaxBytes)
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	g, ok := guideByKey(r.FormValue("key"))
	origin, valid := guideOrigin(r.FormValue("url"))
	if !ok || g.Kind != "oidc" || !valid {
		http.Error(w, "Type the app's address, such as https://app.example.com.", http.StatusBadRequest)
		return
	}
	name, clientID := strings.Split(g.Name, " and ")[0], g.Client
	if clientID == "" {
		clientID = g.Key
	}
	if len(g.Choices) > 0 {
		choice := ""
		for _, c := range g.Choices {
			if c.Value == r.FormValue("choice") {
				choice, name, clientID = c.Value, c.Label, c.Value
			}
		}
		if choice == "" {
			http.Error(w, "Choose which app it is.", http.StatusBadRequest)
			return
		}
	}
	fill := strings.NewReplacer("{origin}", origin, "{app}", clientID).Replace
	redirects := make([]string, len(g.Redirects))
	for i, uri := range g.Redirects {
		redirects[i] = fill(uri)
	}
	policyID := strings.TrimSpace(r.FormValue("policy_id"))
	rule := "Everyone"
	if policyID != "" {
		pol, err := h.policies.GetByID(ctx, policyID)
		if err != nil || pol == nil {
			http.Error(w, "That rule does not exist.", http.StatusBadRequest)
			return
		}
		rule = pol.Name
	}

	var existing string
	h.db.QueryRowContext(ctx, `SELECT client_id FROM oidc_clients WHERE EXISTS (SELECT 1 FROM json_each(redirect_uris) WHERE value=?)`, redirects[0]).Scan(&existing)
	if existing != "" {
		app, _ := h.apps.Get(ctx, "oidc:"+existing)
		out := guideAdded{Existing: true, ClientID: existing, AppURL: h.appURL("oidc:"+existing, "")}
		if app != nil {
			out.Name = app.Name
			if app.HasIcon {
				out.Icon = app.IconPath
			}
		}
		writeJSON(w, out)
		return
	}

	base := clientID
	for n := 2; ; n++ {
		if _, err := h.apps.Get(ctx, "oidc:"+clientID); err != nil {
			break
		}
		clientID = base + "-" + strconv.Itoa(n)
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	secret := hex.EncodeToString(raw)
	if err := h.oidcStorage.CreateClient(ctx, clientID, secret, name, "", "", redirects); err != nil {
		http.Error(w, "The app could not be added.", http.StatusInternalServerError)
		return
	}
	key := "oidc:" + clientID
	if g.Username == "Email" {
		h.db.ExecContext(ctx, `UPDATE oidc_clients SET username_claim='email' WHERE client_id=?`, clientID)
	}
	if policyID != "" {
		h.apps.SetPolicy(ctx, key, policyID)
	}
	out := guideAdded{Name: name, ClientID: clientID, Secret: secret, Rule: rule, AppURL: h.appURL(key, "")}
	if app, err := h.apps.Get(ctx, key); err == nil {
		if problem := h.saveIcon(r, app); problem != "" {
			out.Warning = "Added, but the icon could not be saved. Change it on the app's page."
		} else if app, err := h.apps.Get(ctx, key); err == nil && app.HasIcon {
			out.Icon = app.IconPath
		}
	}
	h.enforcePolicies(ctx)
	h.auditLog.Log(ctx, "client.created", "", h.adminIDFromRequest(r), r.RemoteAddr, clientID)
	writeJSON(w, out)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

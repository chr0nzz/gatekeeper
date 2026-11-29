package admin

import (
	"net/http"
	"strings"
)

type socialProvider struct {
	Key   string
	Name  string
	Where string
	Field string
	Scope string
}

var socialProviders = []socialProvider{
	{"github", "GitHub", "github.com, Settings, Developer settings, OAuth Apps, New OAuth App", "Authorization callback URL", "user:email"},
	{"google", "Google", "console.cloud.google.com, APIs and Services, Credentials, Create credentials, OAuth client ID, Web application", "Authorized redirect URIs", "openid email profile"},
	{"discord", "Discord", "discord.com/developers/applications, New Application, OAuth2", "Redirects", "identify email"},
}

func (h *Handlers) GetSocialSettings(w http.ResponseWriter, r *http.Request) {
	type row struct {
		socialProvider
		On       bool
		ClientID string
		Callback string
	}
	fallback := map[string]string{
		"github":  h.envDefaults.GitHubClientID,
		"google":  h.envDefaults.GoogleClientID,
		"discord": h.envDefaults.DiscordClientID,
	}
	var rows []row
	var on []string
	for _, p := range socialProviders {
		item := row{
			socialProvider: p,
			On:             h.settings.Get(r.Context(), "social_"+p.Key+"_enabled", "0") == "1",
			ClientID:       h.settings.Get(r.Context(), "social_"+p.Key+"_client_id", fallback[p.Key]),
			Callback:       h.baseURL + "/auth/social/" + p.Key + "/callback",
		}
		if item.On {
			on = append(on, p.Name)
		}
		rows = append(rows, item)
	}
	state := "is off."
	if len(on) > 0 {
		state = "with " + joinNames(on) + "."
	}
	data := map[string]interface{}{"Providers": rows, "State": state}
	if r.URL.Query().Get("saved") == "1" {
		data["Success"] = "Saved."
	}
	h.render(w, r, "admin_social.html", data)
}

func (h *Handlers) PostSocialSettings(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(r) {
		http.Error(w, "CSRF check failed", http.StatusForbidden)
		return
	}
	for _, p := range socialProviders {
		prefix := "social_" + p.Key
		enabled := "0"
		if r.FormValue(prefix+"_enabled") == "1" {
			enabled = "1"
		}
		h.settings.Set(r.Context(), prefix+"_enabled", enabled)
		h.settings.Set(r.Context(), prefix+"_client_id", strings.TrimSpace(r.FormValue(prefix+"_client_id")))
		if secret := r.FormValue(prefix + "_client_secret"); secret != "" {
			h.settings.Set(r.Context(), prefix+"_client_secret", strings.TrimSpace(secret))
		}
	}
	h.auditLog.Log(r.Context(), "social.settings_updated", "", h.adminIDFromRequest(r), r.RemoteAddr, "")
	http.Redirect(w, r, h.adminBase+"/social?saved=1", http.StatusSeeOther)
}

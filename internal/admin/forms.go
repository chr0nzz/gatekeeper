package admin

import (
	"fmt"
	"net/http"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
	"github.com/go-chi/chi/v5"
)

type formPage struct {
	Dock      string
	Back      string
	BackLabel string
	Title     string
	Sub       string
	Lede      string
	Action    string
	Button    string
	Danger    bool
	Upload    bool
}

var formPages = map[string]formPage{
	"group": {Dock: "groups", Back: "/groups", BackLabel: "Groups", Title: "New", Sub: "group.",
		Lede: "Apps receive the name exactly as you type it.", Action: "/groups", Button: "Make group"},
	"rule": {Dock: "policies", Back: "/rules", BackLabel: "Rules", Title: "New", Sub: "rule.",
		Lede: "A rule says who may open an app. Make it, add people, then choose it on the app.", Action: "/rules", Button: "Make rule"},
	"rule-sign-in": {Dock: "policies", BackLabel: "Rules", Title: "Sign in", Sub: "for them.",
		Lede: "For forward-auth apps that ask for a username and password with HTTP Basic. Your proxy must pass on the Authorization header.", Button: "Save"},
	"invite": {Dock: "invites", Back: "/invites", BackLabel: "Invites", Title: "New", Sub: "invite.",
		Lede: "You get a link to send. They choose their own password.", Action: "/invites", Button: "Make the link"},
	"admin": {Dock: "settings", Back: "/admins", BackLabel: "Admins", Title: "New", Sub: "admin.",
		Lede: "An admin can change everything here.", Action: "/admins", Button: "Add admin"},
	"webhook": {Dock: "settings", Back: "/notifications", BackLabel: "Notifications", Title: "New", Sub: "notification.",
		Lede: "Choose where to send it and what to send.", Action: "/notifications", Button: "Add"},
	"upload": {Dock: "settings", Back: "/backups", BackLabel: "Backups", Title: "Restore", Sub: "from a file.",
		Lede: "It must come from a GateKeeper with the same SECRET_KEY. Everything here is replaced after you restart GateKeeper, and everyone is signed out.", Action: "/backups/upload", Button: "Restore", Danger: true, Upload: true},
	"user-name":     {Dock: "users", Title: "Name", Sub: "of %s.", Button: "Save"},
	"user-username": {Dock: "users", Title: "Username", Sub: "of %s.", Lede: "Apps set to send usernames get this instead of the email. Lowercase letters, digits, dot, dash and underscore, 2 to 32 of them.", Button: "Save"},
	"user-groups":   {Dock: "users", Title: "Groups", Sub: "of %s.", Lede: "Groups are sent to apps that use them."},
	"user-password": {Dock: "users", Title: "New password", Sub: "for %s.", Lede: "They are signed out everywhere and choose a new password at the next sign-in.", Button: "Set password"},
	"user-admin":    {Dock: "users", Title: "Make an admin", Sub: "of %s.", Lede: "This makes a separate admin account with its own password.", Button: "Make an admin"},
	"my-name":       {Dock: "settings", Back: "/account", BackLabel: "My account", Title: "Your", Sub: "name.", Action: "/account/display-name", Button: "Save"},
	"my-password": {Dock: "settings", Back: "/account", BackLabel: "My account", Title: "Change your", Sub: "password.",
		Lede: "You are signed out on every other device.", Action: "/account/password", Button: "Change password"},
}

func (h *Handlers) renderForm(w http.ResponseWriter, r *http.Request, form string, page formPage, data map[string]interface{}) {
	if data == nil {
		data = map[string]interface{}{}
	}
	data["Form"], data["Page"], data["ActivePage"] = form, page, page.Dock
	h.render(w, r, "admin_form.html", data)
}

func (h *Handlers) getForm(form string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.showForm(w, r, form, "")
	}
}

func (h *Handlers) showForm(w http.ResponseWriter, r *http.Request, form, errMsg string) {
	page := formPages[form]
	data := map[string]interface{}{"Error": errMsg, "Values": r.PostForm}
	switch form {
	case "invite":
		data["Policies"], _ = h.policies.List(r.Context())
	case "webhook":
		data["W"], data["Types"], data["Groups"] = queries.Webhook{Type: "discord", Events: "all"}, webhookTypes, webhookGroups
	case "my-name", "my-password":
		for k, v := range h.profilePageData(r) {
			data[k] = v
		}
	}
	h.renderForm(w, r, form, page, data)
}

func (h *Handlers) getUserForm(form string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		id := chi.URLParam(r, "id")
		user, err := h.users.GetByID(ctx, id)
		if err != nil || user == nil {
			http.NotFound(w, r)
			return
		}
		page := formPages[form]
		name := personName(*user)
		page.Back, page.BackLabel, page.Sub = "/people/"+id, name, fmt.Sprintf(page.Sub, name)
		page.Action = "/people/" + id + "/" + map[string]string{
			"user-name": "name", "user-username": "username", "user-password": "password", "user-admin": "make-admin",
		}[form]
		data := map[string]interface{}{"User": user, "Error": h.userErrors(ctx)[r.URL.Query().Get("err")]}
		if form == "user-username" {
			data["Username"] = user.Username
			if user.Username == "" {
				data["Username"] = queries.SuggestUsername(user.Email)
			}
		}
		if form == "user-groups" {
			data["Groups"] = h.groupMemberships(ctx, id)
		}
		h.renderForm(w, r, form, page, data)
	}
}

func (h *Handlers) GetPolicySignIn(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	pol, err := h.policies.GetByID(r.Context(), id)
	if err != nil || pol == nil {
		http.NotFound(w, r)
		return
	}
	var username string
	h.db.QueryRowContext(r.Context(), `SELECT inject_username FROM policies WHERE id=?`, id).Scan(&username)
	page := formPages["rule-sign-in"]
	page.Back, page.BackLabel, page.Action = "/rules/"+id, pol.Name, "/rules/"+id+"/inject"
	h.renderForm(w, r, "rule-sign-in", page, map[string]interface{}{"SignIn": username})
}

func (h *Handlers) GetWebhook(w http.ResponseWriter, r *http.Request) {
	wh, err := h.webhooks.GetWebhook(r.Context(), chi.URLParam(r, "id"))
	if err != nil || wh == nil {
		http.NotFound(w, r)
		return
	}
	page := formPages["webhook"]
	page.Title, page.Sub, page.Action, page.Button = wh.Name, "notification.", "/notifications/"+wh.ID+"/edit", "Save"
	h.renderForm(w, r, "webhook", page, map[string]interface{}{"W": *wh, "Types": webhookTypes, "Groups": webhookGroups})
}

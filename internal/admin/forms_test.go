package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/chr0nzz/gatekeeper/internal/db/queries"
)

func TestFormPagesRender(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	ctx := context.Background()
	id := a.addUser(t, "u@example.com")
	a.policies(t, "family")
	pol, _ := a.h.policies.GetByName(ctx, "family")
	a.h.groups.Create(ctx, "staff", "")
	a.h.webhooks.CreateWebhook(ctx, queries.Webhook{Name: "Ops", Type: "ntfy", Topic: "alerts", Events: "login.failure"})
	hooks, _ := a.h.webhooks.ListWebhooks(ctx)
	for path, wants := range map[string][]string{
		"/groups/new":                      {`action="/groups"`, `name="name"`},
		"/policies/new":                    {`action="/policies"`, `name="name"`},
		"/policies/" + pol.ID + "/sign-in": {`action="/policies/` + pol.ID + `/inject"`, `name="inject_username"`},
		"/invites/new":                     {`action="/invites"`, `name="policy_ids"`},
		"/admins/new":                      {`action="/admins"`, `name="confirm"`},
		"/webhooks/new":                    {`action="/webhooks"`, `data-event="totp.recovery_used"`},
		"/webhooks/" + hooks[0].ID:         {`action="/webhooks/` + hooks[0].ID + `/edit"`, `value="alerts"`, `value="login.failure"`},
		"/backups/upload":                  {`action="/backups/upload"`, "multipart/form-data"},
		"/users/" + id + "/name":           {`action="/users/` + id + `/name"`, `name="display_name"`},
		"/users/" + id + "/groups":         {"/groups/", ">Add</button>"},
		"/users/" + id + "/password":       {`action="/users/` + id + `/password"`},
		"/users/" + id + "/make-admin":     {`action="/users/` + id + `/make-admin"`},
		"/profile/name":                    {`action="/profile/display-name"`},
		"/profile/password":                {`action="/profile/password"`, `name="current_password"`},
	} {
		rec := a.get(path, cookie)
		body := rec.Body.String()
		for _, want := range append(wants, "</html>", `class="dock-link`, "%!") {
			if strings.Contains(body, want) == (want == "%!") {
				t.Errorf("%s (%d): %q", path, rec.Code, want)
			}
		}
		if anon := a.get(path); anon.Code == http.StatusOK {
			t.Errorf("%s opens without signing in", path)
		}
	}
	for _, path := range []string{"/users/nope/name", "/policies/nope/sign-in", "/webhooks/nope"} {
		if rec := a.get(path, cookie); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
}

func TestFormErrorsKeepWhatWasTyped(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	a.policies(t, "family")
	a.h.groups.Create(context.Background(), "staff", "")
	for path, c := range map[string]struct {
		form url.Values
		want string
	}{
		"/policies": {url.Values{"name": {"family"}, "description": {"typed"}}, `value="typed"`},
		"/groups":   {url.Values{"name": {"staff"}, "description": {"typed"}}, `value="typed"`},
		"/admins":   {url.Values{"email": {"typed@example.com"}, "password": {"a"}, "confirm": {"b"}}, `value="typed@example.com"`},
	} {
		if body := a.postForm(path, c.form, cookie).Body.String(); !strings.Contains(body, "alert-err") || !strings.Contains(body, c.want) {
			t.Errorf("%s lost the form", path)
		}
	}
}

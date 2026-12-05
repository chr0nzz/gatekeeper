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
		"/groups/new":                   {`action="/groups"`, `name="name"`},
		"/rules/new":                    {`action="/rules"`, `name="name"`},
		"/rules/" + pol.ID + "/sign-in": {`action="/rules/` + pol.ID + `/inject"`, `name="inject_username"`},
		"/invites/new":                  {`action="/invites"`, `name="policy_ids"`},
		"/admins/new":                   {`action="/admins"`, `name="confirm"`},
		"/notifications/new":            {`action="/notifications"`, `data-event="totp.recovery_used"`},
		"/notifications/" + hooks[0].ID: {`action="/notifications/` + hooks[0].ID + `/edit"`, `value="alerts"`, `value="login.failure"`},
		"/backups/upload":               {`action="/backups/upload"`, "multipart/form-data"},
		"/people/" + id + "/name":       {`action="/people/` + id + `/name"`, `name="display_name"`},
		"/people/" + id + "/username":   {`action="/people/` + id + `/username"`, `name="username"`},
		"/people/" + id + "/groups":     {"/groups/", ">Add</button>"},
		"/people/" + id + "/password":   {`action="/people/` + id + `/password"`},
		"/people/" + id + "/make-admin": {`action="/people/` + id + `/make-admin"`},
		"/account/name":                 {`action="/account/display-name"`},
		"/account/password":             {`action="/account/password"`, `name="current_password"`},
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
	for _, path := range []string{"/people/nope/name", "/rules/nope/sign-in", "/notifications/nope"} {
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
		"/rules":  {url.Values{"name": {"family"}, "description": {"typed"}}, `value="typed"`},
		"/groups": {url.Values{"name": {"staff"}, "description": {"typed"}}, `value="typed"`},
		"/admins": {url.Values{"email": {"typed@example.com"}, "password": {"a"}, "confirm": {"b"}}, `value="typed@example.com"`},
	} {
		if body := a.postForm(path, c.form, cookie).Body.String(); !strings.Contains(body, "alert-err") || !strings.Contains(body, c.want) {
			t.Errorf("%s lost the form", path)
		}
	}
}

func TestWebhookOwnNetwork(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	ctx := context.Background()
	for kind, want := range map[string]bool{"ntfy_self": true, "generic": true, "discord": false, "slack": false, "email": false} {
		a.db.Exec(`DELETE FROM webhooks`)
		a.postForm("/notifications", url.Values{"name": {"n"}, "type": {kind}, "url": {"https://192.168.1.1"}, "topic": {"t"}, "local_network": {"1"}}, cookie)
		hooks, _ := a.h.webhooks.ListWebhooks(ctx)
		if len(hooks) != 1 || hooks[0].Local != want {
			t.Fatalf("%s: %+v", kind, hooks)
		}
		enabled, _ := a.h.webhooks.ListEnabledForEvent(ctx, "login.failure")
		if len(enabled) != 1 || enabled[0].Local != want {
			t.Errorf("%s when sending: %+v", kind, enabled)
		}
	}
	a.db.Exec(`DELETE FROM webhooks`)
	a.postForm("/notifications", url.Values{"name": {"n"}, "type": {"ntfy_self"}, "url": {"http://127.0.0.1:9"}, "topic": {"t"}}, cookie)
	hooks, _ := a.h.webhooks.ListWebhooks(ctx)
	path := "/notifications/" + hooks[0].ID
	if hooks[0].Local {
		t.Error("it is allowed without the tick")
	}
	if body := a.postForm(path+"/test", nil, cookie).Body.String(); !strings.Contains(body, "It is on my own network") {
		t.Error("the test does not say what to tick")
	}
	a.postForm(path+"/edit", url.Values{"name": {"n"}, "type": {"ntfy_self"}, "url": {"http://127.0.0.1:9"}, "topic": {"t"}, "local_network": {"1"}}, cookie)
	if body := a.get(path, cookie).Body.String(); !strings.Contains(body, `name="local_network" value="1" checked`) {
		t.Error("the tick is not shown")
	}
	if body := a.postForm(path+"/test", nil, cookie).Body.String(); !strings.Contains(body, "not permitted") {
		t.Error("the machine itself can be reached")
	}
	a.postForm(path+"/edit", url.Values{"name": {"n"}, "type": {"ntfy_self"}, "url": {"http://127.0.0.1:9"}, "topic": {"t"}}, cookie)
	if wh, _ := a.h.webhooks.GetWebhook(ctx, hooks[0].ID); wh.Local {
		t.Error("the tick cannot be taken off")
	}
}

package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestSetupGuides(t *testing.T) {
	a := newAdminHarness(t)
	body := a.get("/guides/apps", a.signIn(t)).Body.String()
	for _, g := range guidesFor("https://auth.example.com") {
		if !strings.Contains(body, `data-guide="`+g.Key+`"`) || !strings.Contains(body, `<option value="`+g.Key+`">`) {
			t.Errorf("%s is missing from the setup page", g.Key)
		}
		page, _, _ := strings.Cut(g.Doc, "#")
		if _, err := os.Stat("../../docs/integrations/" + page + ".md"); err != nil {
			t.Errorf("%s links to a missing docs page: %v", g.Key, err)
		}
		if strings.Contains(g.Blocks[0].Code+g.Blocks[0].Note, "{base}") {
			t.Errorf("%s still has {base}", g.Key)
		}
	}
}

func TestAddAppFromGuide(t *testing.T) {
	a := newAdminHarness(t)
	cookie := a.signIn(t)
	add := func(form url.Values) (int, guideAdded) {
		rec := a.postForm("/guides/apps/add", form, cookie)
		var out guideAdded
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	stored := func(id string) (uris, claim string) {
		a.h.db.QueryRow(`SELECT redirect_uris, username_claim FROM oidc_clients WHERE client_id=?`, id).Scan(&uris, &claim)
		return
	}

	code, out := add(url.Values{"key": {"grafana"}, "url": {"grafana.home.lab/"}})
	if code != http.StatusOK || out.ClientID != "grafana" || len(out.Secret) != 64 || out.Name != "Grafana" || out.Rule != "Everyone" || out.Existing {
		t.Fatalf("add grafana: %d %+v", code, out)
	}
	if uris, claim := stored("grafana"); uris != `["https://grafana.home.lab/login/generic_oauth"]` || claim != "username" {
		t.Errorf("grafana stored %s %s", uris, claim)
	}
	if n, actor := a.audits("client.created"); n != 1 || actor != a.adminID {
		t.Errorf("log: %d by %q", n, actor)
	}
	if _, again := add(url.Values{"key": {"grafana"}, "url": {"https://grafana.home.lab"}}); !again.Existing || again.ClientID != "grafana" || again.Secret != "" {
		t.Errorf("the same address again: %+v", again)
	}
	if _, second := add(url.Values{"key": {"grafana"}, "url": {"https://metrics.home.lab"}}); second.ClientID != "grafana-2" {
		t.Errorf("a second Grafana: %+v", second)
	}
	if _, immich := add(url.Values{"key": {"immich"}, "url": {"https://photos.home.lab"}}); immich.ClientID != "immich" {
		t.Errorf("immich: %+v", immich)
	} else if uris, claim := stored("immich"); claim != "email" || !strings.Contains(uris, "app.immich:///oauth-callback") || !strings.Contains(uris, "https://photos.home.lab/user-settings") {
		t.Errorf("immich stored %s %s", uris, claim)
	}
	if _, radarr := add(url.Values{"key": {"arr-oidc"}, "url": {"https://radarr.home.lab"}, "choice": {"radarr"}}); radarr.ClientID != "radarr" || radarr.Name != "Radarr" {
		t.Errorf("radarr: %+v", radarr)
	}
	a.policies(t, "family")
	family, _ := a.h.policies.GetByName(context.Background(), "family")
	if _, ruled := add(url.Values{"key": {"komodo"}, "url": {"https://komodo.home.lab"}, "policy_id": {family.ID}}); ruled.Rule != "family" {
		t.Errorf("komodo with a rule: %+v", ruled)
	} else if app, _ := a.h.apps.Get(context.Background(), "oidc:komodo"); app.PolicyID != family.ID {
		t.Errorf("komodo rule = %q", app.PolicyID)
	}
	for name, form := range map[string]url.Values{
		"no address":      {"key": {"grafana"}},
		"a path":          {"key": {"grafana"}, "url": {"https://grafana.home.lab/sub"}},
		"another scheme":  {"key": {"grafana"}, "url": {"javascript:alert(1)"}},
		"forward-auth":    {"key": {"dozzle"}, "url": {"https://logs.home.lab"}},
		"unknown app":     {"key": {"nope"}, "url": {"https://x.home.lab"}},
		"no choice":       {"key": {"arr-oidc"}, "url": {"https://sonarr.home.lab"}},
		"an unknown rule": {"key": {"grafana"}, "url": {"https://g3.home.lab"}, "policy_id": {"nope"}},
	} {
		if code, _ := add(form); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	if rec := a.postWithoutCSRF("/guides/apps/add", cookie); rec.Code != http.StatusForbidden {
		t.Errorf("without CSRF: %d", rec.Code)
	}
	if rec := a.postForm("/guides/apps/add", url.Values{"key": {"grafana"}, "url": {"https://g4.home.lab"}}); rec.Code == http.StatusOK {
		t.Error("added without signing in")
	}
}

package admin

import "strings"

type guideRow struct {
	Label, Value string
	Copy         bool
}

type guideBlock struct {
	Title, Code, Note string
	Rows              []guideRow
}

type guideChoice struct{ Label, Value, Port string }

type appGuide struct {
	Key, Name, Short, Kind, Client, Icon, Example, Backend, Doc, Username string
	Redirects                                                             []string
	Choices                                                               []guideChoice
	Blocks                                                                []guideBlock
}

func row(label, value string) guideRow  { return guideRow{label, value, true} }
func note(label, value string) guideRow { return guideRow{label, value, false} }

var oidcClient = []guideRow{row("Client ID", "{client}"), row("Client secret", "{secret}")}

func discovery(label string) guideRow {
	return row(label, "{base}/.well-known/openid-configuration")
}

const arrRoutes = `http:
  routers:
    {app}:
      rule: "Host(` + "`{host}`" + `)"
      entryPoints: [https]
      middlewares:
        - gk-auth@file
      service: {app}
      tls:
        certResolver: cloudflare

    {app}-api:
      rule: "Host(` + "`{host}`" + `) && PathPrefix(` + "`/api`" + `)"
      entryPoints: [https]
      service: {app}
      tls:
        certResolver: cloudflare

  services:
    {app}:
      loadBalancer:
        servers:
          - url: "{backend}"`

var appGuides = []appGuide{
	{Key: "audiobookshelf", Name: "Audiobookshelf", Kind: "oidc", Example: "https://audiobooks.example.com", Doc: "audiobookshelf", Username: "Username",
		Redirects: []string{"{origin}/auth/openid/callback", "{origin}/auth/openid/mobile-redirect"},
		Blocks: []guideBlock{{Title: "Settings > Authentication > OpenID Connect", Rows: append([]guideRow{
			row("Issuer URL", "{base}"), note("Then", "Click Auto-populate")}, append(oidcClient,
			note("Signing algorithm", "RS256"), note("Allowed mobile redirect URIs", "Keep audiobookshelf://oauth"))...)}}},
	{Key: "dozzle", Name: "Dozzle", Kind: "forward", Example: "https://logs.example.com", Doc: "dozzle",
		Blocks: []guideBlock{
			{Title: "Hand the sign-in to GateKeeper", Code: "environment:\n  - DOZZLE_AUTH_PROVIDER=forward-proxy\n  - DOZZLE_AUTH_HEADER_USER=X-Auth-Email\n  - DOZZLE_AUTH_HEADER_EMAIL=X-Auth-Email\n  - DOZZLE_AUTH_HEADER_NAME=X-Auth-Email",
				Note: "Dozzle trusts these headers on every request. Never open its port to anyone but your proxy."},
			{Title: "Traefik", Code: "labels:\n  - traefik.http.routers.dozzle.rule=Host(`{host}`)\n  - traefik.http.routers.dozzle.middlewares=gk-auth@file", Note: "The gk-auth middleware must pass X-Auth-Email on, see Reverse proxy auth."}}},
	{Key: "gitea", Name: "Gitea and Forgejo", Kind: "oidc", Example: "https://git.example.com", Doc: "gitea", Username: "Username",
		Redirects: []string{"{origin}/user/oauth2/GateKeeper/callback"},
		Blocks: []guideBlock{{Title: "Site Administration > Identity & Access > Authentication Sources > Add", Rows: append([]guideRow{
			note("Authentication type", "OAuth2"), row("Authentication name", "GateKeeper"), note("OAuth2 provider", "OpenID Connect")}, append(oidcClient,
			discovery("OpenID Connect Auto Discovery URL"), row("Additional scopes", "email profile"), row("Claim name providing group names", "groups"))...),
			Note: "The authentication name is part of the redirect address. If you change it, change the address in GateKeeper too."}}},
	{Key: "grafana", Name: "Grafana", Kind: "oidc", Example: "https://grafana.example.com", Doc: "grafana", Username: "Username",
		Redirects: []string{"{origin}/login/generic_oauth"},
		Blocks: []guideBlock{{Title: "Grafana environment", Code: `environment:
  - GF_SERVER_ROOT_URL={origin}
  - GF_AUTH_GENERIC_OAUTH_ENABLED=true
  - GF_AUTH_GENERIC_OAUTH_NAME=GateKeeper
  - GF_AUTH_GENERIC_OAUTH_CLIENT_ID={client}
  - GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET={secret}
  - GF_AUTH_GENERIC_OAUTH_SCOPES=openid email profile
  - GF_AUTH_GENERIC_OAUTH_AUTH_URL={base}/authorize
  - GF_AUTH_GENERIC_OAUTH_TOKEN_URL={base}/oauth/token
  - GF_AUTH_GENERIC_OAUTH_API_URL={base}/userinfo
  - GF_AUTH_GENERIC_OAUTH_USE_PKCE=true
  - GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP=true
  - GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH=contains(groups[*], 'admins') && 'Admin' || 'Viewer'`,
			Note: "People in the GateKeeper group admins become Grafana admins, everyone else a viewer. Change the group name to yours."}}},
	{Key: "home-assistant", Name: "Home Assistant", Kind: "oidc", Example: "https://home.example.com", Doc: "home-assistant", Username: "Username",
		Redirects: []string{"{origin}/auth/oidc/callback"},
		Blocks: []guideBlock{{Title: "Install hass-oidc-auth from HACS, then add to configuration.yaml", Code: `auth_oidc:
  client_id: {client}
  client_secret: !secret gatekeeper_client_secret
  discovery_url: {base}/.well-known/openid-configuration
  display_name: GateKeeper
  roles:
    admin: admins`,
			Note: "Put the secret in secrets.yaml as gatekeeper_client_secret. GateKeeper needs it: apps without a secret are not supported. People in the group admins become Home Assistant admins."}}},
	{Key: "immich", Name: "Immich", Kind: "oidc", Example: "https://immich.example.com", Doc: "immich", Username: "Email",
		Redirects: []string{"{origin}/auth/login", "{origin}/user-settings", "app.immich:///oauth-callback"},
		Blocks: []guideBlock{{Title: "Administration > Settings > OAuth", Rows: append([]guideRow{row("Issuer URL", "{base}")}, append(oidcClient,
			row("Scope", "openid email profile"), note("ID Token Signed Response Alg", "RS256"), note("Userinfo Signed Response Alg", "none"), note("Mobile Redirect URI Override", "leave empty"))...),
			Note: "All three redirect addresses are needed. The last one is the phone app and is not a typo, it has three slashes."}}},
	{Key: "komodo", Name: "Komodo", Kind: "oidc", Example: "https://komodo.example.com", Doc: "komodo", Username: "Username",
		Redirects: []string{"{origin}/auth/oidc/callback"},
		Blocks: []guideBlock{{Title: "Komodo Core environment", Code: "environment:\n  - KOMODO_HOST={origin}\n  - KOMODO_OIDC_ENABLED=true\n  - KOMODO_OIDC_PROVIDER={base}\n  - KOMODO_OIDC_CLIENT_ID={client}\n  - KOMODO_OIDC_CLIENT_SECRET={secret}",
			Note: "A Komodo admin has to enable each new person after their first sign-in, unless KOMODO_ENABLE_NEW_USERS=true."}}},
	{Key: "nextcloud", Name: "Nextcloud", Kind: "oidc", Example: "https://cloud.example.com", Doc: "nextcloud", Username: "Username",
		Redirects: []string{"{origin}/apps/user_oidc/code"},
		Blocks: []guideBlock{{Title: "Install OpenID Connect user backend, then Settings > OpenID Connect > Registered Providers", Rows: append([]guideRow{
			row("Identifier", "GateKeeper")}, append(oidcClient, discovery("Discovery endpoint"), row("Scope", "openid email profile"), row("User ID mapping", "preferred_username"))...),
			Note: "The client secret may be at most 64 characters. Make one in GateKeeper gives exactly 64."}}},
	{Key: "paperless", Name: "Paperless-ngx", Kind: "oidc", Icon: "paperless-ngx", Example: "https://paperless.example.com", Doc: "paperless", Username: "Username",
		Redirects: []string{"{origin}/accounts/oidc/gatekeeper/login/callback/"},
		Blocks: []guideBlock{{Title: "Paperless environment", Code: `environment:
  - PAPERLESS_APPS=allauth.socialaccount.providers.openid_connect
  - 'PAPERLESS_SOCIALACCOUNT_PROVIDERS={"openid_connect":{"SCOPE":["openid","profile","email"],"OAUTH_PKCE_ENABLED":true,"APPS":[{"provider_id":"gatekeeper","name":"GateKeeper","client_id":"{client}","secret":"{secret}","settings":{"server_url":"{base}"}}]}}'`,
			Note: "The redirect address ends with a slash. Keep it."}}},
	{Key: "portainer", Name: "Portainer", Kind: "oidc", Example: "https://portainer.example.com", Doc: "portainer", Username: "Username",
		Redirects: []string{"{origin}/"},
		Blocks: []guideBlock{{Title: "Settings > Authentication > OAuth > Custom", Rows: append(oidcClient,
			row("Authorization URL", "{base}/authorize"), row("Access token URL", "{base}/oauth/token"), row("Resource URL", "{base}/userinfo"),
			row("Redirect URL", "{origin}/"), row("User identifier", "preferred_username"), row("Scopes", "openid profile email")),
			Note: "Separate the scopes with spaces, not commas. Turn on Automatic user provisioning to let new people in."}}},
	{Key: "proxmox", Name: "Proxmox VE", Kind: "oidc", Example: "https://pve.example.com:8006", Doc: "proxmox", Username: "Username",
		Redirects: []string{"{origin}"},
		Blocks: []guideBlock{{Title: "Datacenter > Permissions > Realms > Add > OpenID Connect Server", Rows: []guideRow{
			row("Issuer URL", "{base}"), row("Realm", "gatekeeper"), row("Client ID", "{client}"), row("Client key", "{secret}"),
			row("Username claim", "username"), row("Scopes", "openid email profile"), note("Autocreate users", "On")},
			Note: "The redirect address is the address you open Proxmox at, with its port and no path. New people sign in as name@gatekeeper and have no rights until you give them some."}}},
	{Key: "arr-oidc", Name: "Sonarr 5 and Radarr 7", Kind: "oidc", Icon: "{app}",
		Choices: []guideChoice{{"Sonarr", "sonarr", "8989"}, {"Radarr", "radarr", "7878"}}, Example: "https://sonarr.example.com", Doc: "servarr#sign-in-with-gatekeeper", Username: "Email",
		Redirects: []string{"{origin}/signin-oidc"},
		Blocks: []guideBlock{{Title: "Settings > General > Security, with Show Advanced on", Rows: []guideRow{
			note("Authentication", "OIDC"), note("Authentication required", "Enabled"), row("OIDC authority", "{base}"), row("OIDC client ID", "{client}"),
			row("OIDC client secret", "{secret}"), note("OIDC user", "Your email address"), row("OIDC scopes", "openid email profile"), note("Trusted networks", "Your proxy's address")},
			Note: "One person only. Older versions have no OIDC, use the forward-auth guide for them."}}},
	{Key: "traefik-manager", Name: "Traefik Manager", Kind: "oidc", Example: "https://traefik-manager.example.com", Doc: "traefik-manager", Username: "Email",
		Redirects: []string{"{origin}/auth/oidc/callback"},
		Blocks: []guideBlock{{Title: "Traefik Manager environment", Code: "environment:\n  - OIDC_ENABLED=true\n  - OIDC_PROVIDER_URL={base}\n  - OIDC_CLIENT_ID={client}\n  - OIDC_CLIENT_SECRET={secret}\n  - OIDC_DISPLAY_NAME=GateKeeper\n  - OIDC_ALLOWED_GROUPS=admins",
			Note: "Set OIDC_ALLOWED_GROUPS or OIDC_ALLOWED_EMAILS, or everyone is refused. You can also set it all under Settings > Authentication."}}},
	{Key: "vaultwarden", Name: "Vaultwarden", Kind: "oidc", Example: "https://vault.example.com", Doc: "vaultwarden", Username: "Username",
		Redirects: []string{"{origin}/identity/connect/oidc-signin"},
		Blocks: []guideBlock{{Title: "Vaultwarden environment", Code: "environment:\n  - DOMAIN={origin}\n  - SSO_ENABLED=true\n  - SSO_AUTHORITY={base}\n  - SSO_CLIENT_ID={client}\n  - SSO_CLIENT_SECRET={secret}",
			Note: "Vaultwarden only accepts verified email addresses. Use Mark as verified on a person's page if needed. People still unlock their vault with their master password."}}},
	{Key: "arr", Name: "Sonarr, Radarr, Lidarr", Kind: "forward", Example: "https://sonarr.example.com", Backend: "http://10.0.0.10:{port}", Doc: "servarr",
		Choices: []guideChoice{{"Sonarr", "sonarr", "8989"}, {"Radarr", "radarr", "7878"}, {"Lidarr", "lidarr", "8686"}},
		Blocks: []guideBlock{
			{Title: "1. Turn off its own login", Code: "environment:\n  - {APP}__AUTH__METHOD=External", Note: "Restart the container afterwards. Do not set AUTH__ENABLED, it forces the login page back on."},
			{Title: "2. Traefik routes", Code: arrRoutes, Note: "The second route lets the applications reach each other with an API key. It still needs that key, so nothing is left open."}}},
	{Key: "prowlarr", Name: "Prowlarr", Kind: "forward", Example: "https://prowlarr.example.com", Backend: "http://10.0.0.10:9696", Doc: "servarr#prowlarr-needs-a-wider-rule",
		Blocks: []guideBlock{
			{Title: "1. Turn off its own login", Code: "environment:\n  - PROWLARR__AUTH__METHOD=External"},
			{Title: "2. Traefik routes", Code: strings.ReplaceAll(strings.Replace(arrRoutes, "PathPrefix(`/api`)", "(PathPrefix(`/api`) || PathRegexp(`^/[0-9]+/(api|download)`))", 1), "{app}", "prowlarr"),
				Note: "Prowlarr serves each indexer at /1/api, with the number first, so a plain /api rule misses it and searches return nothing."}}},
	{Key: "traefik-dashboard", Name: "Traefik dashboard", Kind: "forward", Example: "https://traefik.example.com", Doc: "traefik-dashboard",
		Blocks: []guideBlock{{Title: "Traefik dynamic configuration", Code: "http:\n  routers:\n    dashboard:\n      rule: \"Host(`{host}`)\"\n      entryPoints: [https]\n      middlewares:\n        - gk-auth@file\n      service: api@internal\n      tls:\n        certResolver: cloudflare",
			Note: "One router covers both the dashboard and its /api. Keep api.insecure off, so port 8080 is not open without a sign-in."}}},
	{Key: "uptime-kuma", Name: "Uptime Kuma", Kind: "forward", Example: "https://status.example.com", Backend: "http://10.0.0.10:3001", Doc: "uptime-kuma",
		Blocks: []guideBlock{
			{Title: "1. Turn off its own login", Rows: []guideRow{note("Settings > Security", "Disable Authentication")}, Note: "Do this only once GateKeeper guards it, or anyone can open it."},
			{Title: "2. Traefik routes", Code: "http:\n  routers:\n    kuma:\n      rule: \"Host(`{host}`)\"\n      entryPoints: [https]\n      middlewares:\n        - gk-auth@file\n      service: kuma\n      tls:\n        certResolver: cloudflare\n\n    kuma-public:\n      rule: \"Host(`{host}`) && (PathPrefix(`/status`) || PathPrefix(`/api/status-page`) || PathPrefix(`/api/push`) || PathPrefix(`/api/badge`) || PathPrefix(`/assets`) || PathPrefix(`/upload`))\"\n      entryPoints: [https]\n      service: kuma\n      tls:\n        certResolver: cloudflare\n\n  services:\n    kuma:\n      loadBalancer:\n        servers:\n          - url: \"{backend}\"",
				Note: "The second route keeps status pages, badges and push monitors open. Leave it out if you use none of them."}}},
}

func guidesFor(base string) []appGuide {
	out := make([]appGuide, len(appGuides))
	fill := strings.NewReplacer("{base}", base).Replace
	for i, g := range appGuides {
		g.Blocks = append([]guideBlock(nil), g.Blocks...)
		for j, b := range g.Blocks {
			b.Code = fill(b.Code)
			b.Rows = append([]guideRow(nil), b.Rows...)
			for k := range b.Rows {
				b.Rows[k].Value = fill(b.Rows[k].Value)
			}
			g.Blocks[j] = b
		}
		if g.Client == "" {
			g.Client = g.Key
		}
		g.Short = strings.Split(g.Name, " and ")[0]
		if g.Icon == "" {
			g.Icon = g.Key
		}
		out[i] = g
	}
	return out
}

---
title: Apps
sub: with setup guides.
description: Step-by-step settings for popular self-hosted apps.
---

Each guide lists the exact settings for one app. **Apps > Setup guides > Applications** in the admin panel shows the same settings with your own addresses filled in, and for OIDC apps a button that adds the app to GateKeeper for you.

## Sign in with GateKeeper

These apps support OIDC (OpenID Connect, a standard way for an app to let another server handle the sign-in). People click a GateKeeper button in the app.

- [Audiobookshelf](/integrations/audiobookshelf)
- [Gitea and Forgejo](/integrations/gitea)
- [Grafana](/integrations/grafana)
- [Home Assistant](/integrations/home-assistant)
- [Immich](/integrations/immich)
- [Komodo](/integrations/komodo)
- [Nextcloud](/integrations/nextcloud)
- [Paperless-ngx](/integrations/paperless)
- [Portainer](/integrations/portainer)
- [Proxmox VE](/integrations/proxmox)
- [Sonarr 5 and Radarr 7](/integrations/servarr#sign-in-with-gatekeeper)
- [Traefik Manager](/integrations/traefik-manager)
- [Vaultwarden](/integrations/vaultwarden)

## Behind forward-auth

These apps sit behind your proxy, which asks GateKeeper before letting anyone through. See [Traefik](/integrations/traefik-forwardauth), [Caddy](/integrations/caddy) or [Nginx](/integrations/nginx) first.

- [Dozzle](/integrations/dozzle)
- [Sonarr, Radarr, Lidarr](/integrations/servarr)
- [Prowlarr](/integrations/servarr#prowlarr-needs-a-wider-rule)
- [Traefik dashboard](/integrations/traefik-dashboard)
- [Uptime Kuma](/integrations/uptime-kuma)

Guides marked **Not tested with GateKeeper yet** come from the app's own documentation.

Missing an app? Any app with OIDC works with the [OIDC settings](/oidc/provider), and any web app works behind forward-auth.

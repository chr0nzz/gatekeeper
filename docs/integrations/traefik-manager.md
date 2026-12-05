---
title: Traefik Manager
description: Sign in to Traefik Manager with GateKeeper.
---

[Traefik Manager](https://github.com/chr0nzz/traefik-manager) has OIDC built in.

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Traefik Manager to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Traefik Manager` |
| Client ID | `traefik-manager` |
| Client secret | Make one and copy it |
| Username sent to the app | Email |

Where to send people after sign-in, with your own address instead of `https://traefik-manager.example.com`:

```
https://traefik-manager.example.com/auth/oidc/callback
```

## Step 2 - Traefik Manager environment

```yaml
environment:
  - OIDC_ENABLED=true
  - OIDC_PROVIDER_URL=https://auth.example.com
  - OIDC_CLIENT_ID=traefik-manager
  - OIDC_CLIENT_SECRET=the-secret-from-gatekeeper
  - OIDC_DISPLAY_NAME=GateKeeper
  - OIDC_ALLOWED_GROUPS=admins
```

Set OIDC_ALLOWED_GROUPS or OIDC_ALLOWED_EMAILS, or everyone is refused. You can also set it all under Settings > Authentication.

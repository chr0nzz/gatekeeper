---
title: Grafana
description: Sign in to Grafana with GateKeeper and map groups to roles.
---

[Grafana](https://grafana.com) signs in through its Generic OAuth settings. GateKeeper groups can decide who becomes an admin.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Grafana to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Grafana` |
| Client ID | `grafana` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://grafana.example.com`:

```
https://grafana.example.com/login/generic_oauth
```

## Step 2 - Grafana environment

```yaml
environment:
  - GF_SERVER_ROOT_URL=https://grafana.example.com
  - GF_AUTH_GENERIC_OAUTH_ENABLED=true
  - GF_AUTH_GENERIC_OAUTH_NAME=GateKeeper
  - GF_AUTH_GENERIC_OAUTH_CLIENT_ID=grafana
  - GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=the-secret-from-gatekeeper
  - GF_AUTH_GENERIC_OAUTH_SCOPES=openid email profile
  - GF_AUTH_GENERIC_OAUTH_AUTH_URL=https://auth.example.com/authorize
  - GF_AUTH_GENERIC_OAUTH_TOKEN_URL=https://auth.example.com/oauth/token
  - GF_AUTH_GENERIC_OAUTH_API_URL=https://auth.example.com/userinfo
  - GF_AUTH_GENERIC_OAUTH_USE_PKCE=true
  - GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP=true
  - GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH=contains(groups[*], 'admins') && 'Admin' || 'Viewer'
```

People in the GateKeeper group admins become Grafana admins, everyone else a viewer. Change the group name to yours.

---
title: Home Assistant
description: Sign in to Home Assistant with GateKeeper.
---

Home Assistant has no OIDC of its own. The community add-on [hass-oidc-auth](https://github.com/christiaangoossens/hass-oidc-auth), installed from HACS (the Home Assistant Community Store), adds it.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Home Assistant to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Home Assistant` |
| Client ID | `home-assistant` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://home.example.com`:

```
https://home.example.com/auth/oidc/callback
```

## Step 2 - install hass-oidc-auth from HACS, then add to configuration.yaml

```yaml
auth_oidc:
  client_id: home-assistant
  client_secret: !secret gatekeeper_client_secret
  discovery_url: https://auth.example.com/.well-known/openid-configuration
  display_name: GateKeeper
  roles:
    admin: admins
```

Put the secret in secrets.yaml as gatekeeper_client_secret. GateKeeper needs it: apps without a secret are not supported. People in the group admins become Home Assistant admins.

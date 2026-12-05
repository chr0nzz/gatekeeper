---
title: Paperless-ngx
description: Sign in to Paperless-ngx with GateKeeper.
---

[Paperless-ngx](https://docs.paperless-ngx.com) signs in with OIDC through two environment variables.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Paperless-ngx to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Paperless-ngx` |
| Client ID | `paperless` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://paperless.example.com`:

```
https://paperless.example.com/accounts/oidc/gatekeeper/login/callback/
```

## Step 2 - Paperless environment

```yaml
environment:
  - PAPERLESS_APPS=allauth.socialaccount.providers.openid_connect
  - 'PAPERLESS_SOCIALACCOUNT_PROVIDERS={"openid_connect":{"SCOPE":["openid","profile","email"],"OAUTH_PKCE_ENABLED":true,"APPS":[{"provider_id":"gatekeeper","name":"GateKeeper","client_id":"paperless","secret":"the-secret-from-gatekeeper","settings":{"server_url":"https://auth.example.com"}}]}}'
```

The redirect address ends with a slash. Keep it.

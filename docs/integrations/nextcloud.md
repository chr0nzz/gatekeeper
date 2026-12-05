---
title: Nextcloud
description: Sign in to Nextcloud with GateKeeper.
---

Nextcloud signs in with OIDC through its official app, **OpenID Connect user backend**.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Nextcloud to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Nextcloud` |
| Client ID | `nextcloud` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://cloud.example.com`:

```
https://cloud.example.com/apps/user_oidc/code
```

## Step 2 - install OpenID Connect user backend, then Settings > OpenID Connect > Registered Providers

| Setting | Value |
|---|---|
| Identifier | `GateKeeper` |
| Client ID | `nextcloud` |
| Client secret | The secret from GateKeeper |
| Discovery endpoint | `https://auth.example.com/.well-known/openid-configuration` |
| Scope | `openid email profile` |
| User ID mapping | `preferred_username` |

The client secret may be at most 64 characters. Make one in GateKeeper gives exactly 64.

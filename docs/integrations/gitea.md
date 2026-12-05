---
title: Gitea and Forgejo
description: Sign in to Gitea or Forgejo with GateKeeper.
---

[Gitea](https://about.gitea.com) and [Forgejo](https://forgejo.org) add GateKeeper as an authentication source. Both use the same settings.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Gitea to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Gitea and Forgejo` |
| Client ID | `gitea` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://git.example.com`:

```
https://git.example.com/user/oauth2/GateKeeper/callback
```

## Step 2 - Site Administration > Identity & Access > Authentication Sources > Add

| Setting | Value |
|---|---|
| Authentication type | OAuth2 |
| Authentication name | `GateKeeper` |
| OAuth2 provider | OpenID Connect |
| Client ID | `gitea` |
| Client secret | The secret from GateKeeper |
| OpenID Connect Auto Discovery URL | `https://auth.example.com/.well-known/openid-configuration` |
| Additional scopes | `email profile` |
| Claim name providing group names | `groups` |

The authentication name is part of the redirect address. If you change it, change the address in GateKeeper too.

---
title: Portainer
description: Sign in to Portainer with GateKeeper.
---

[Portainer](https://www.portainer.io) signs in through its custom OAuth settings.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Portainer to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Portainer` |
| Client ID | `portainer` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://portainer.example.com`:

```
https://portainer.example.com/
```

## Step 2 - Settings > Authentication > OAuth > Custom

| Setting | Value |
|---|---|
| Client ID | `portainer` |
| Client secret | The secret from GateKeeper |
| Authorization URL | `https://auth.example.com/authorize` |
| Access token URL | `https://auth.example.com/oauth/token` |
| Resource URL | `https://auth.example.com/userinfo` |
| Redirect URL | `https://portainer.example.com/` |
| User identifier | `preferred_username` |
| Scopes | `openid profile email` |

Separate the scopes with spaces, not commas. Turn on Automatic user provisioning to let new people in.

---
title: Audiobookshelf
description: Sign in to Audiobookshelf on the web and in its phone app.
---

[Audiobookshelf](https://www.audiobookshelf.org) has OpenID Connect (OIDC, a standard way for an app to let another server handle the sign-in) built in.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Audiobookshelf to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Audiobookshelf` |
| Client ID | `audiobookshelf` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://audiobooks.example.com`:

```
https://audiobooks.example.com/auth/openid/callback
https://audiobooks.example.com/auth/openid/mobile-redirect
```

## Step 2 - Settings > Authentication > OpenID Connect

| Setting | Value |
|---|---|
| Issuer URL | `https://auth.example.com` |
| Then | Click Auto-populate |
| Client ID | `audiobookshelf` |
| Client secret | The secret from GateKeeper |
| Signing algorithm | RS256 |
| Allowed mobile redirect URIs | Keep audiobookshelf://oauth |

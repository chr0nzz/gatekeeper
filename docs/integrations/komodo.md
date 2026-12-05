---
title: Komodo
description: Sign in to Komodo with GateKeeper.
---

[Komodo](https://komo.do) has OIDC built in and is set up with environment variables.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Komodo to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Komodo` |
| Client ID | `komodo` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://komodo.example.com`:

```
https://komodo.example.com/auth/oidc/callback
```

## Step 2 - Komodo Core environment

```yaml
environment:
  - KOMODO_HOST=https://komodo.example.com
  - KOMODO_OIDC_ENABLED=true
  - KOMODO_OIDC_PROVIDER=https://auth.example.com
  - KOMODO_OIDC_CLIENT_ID=komodo
  - KOMODO_OIDC_CLIENT_SECRET=the-secret-from-gatekeeper
```

A Komodo admin has to enable each new person after their first sign-in, unless KOMODO_ENABLE_NEW_USERS=true.

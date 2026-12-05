---
title: Vaultwarden
description: Sign in to Vaultwarden with GateKeeper.
---

[Vaultwarden](https://github.com/dani-garcia/vaultwarden) supports single sign-on with OIDC. People still unlock their vault with their master password.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Vaultwarden to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Vaultwarden` |
| Client ID | `vaultwarden` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://vault.example.com`:

```
https://vault.example.com/identity/connect/oidc-signin
```

## Step 2 - Vaultwarden environment

```yaml
environment:
  - DOMAIN=https://vault.example.com
  - SSO_ENABLED=true
  - SSO_AUTHORITY=https://auth.example.com
  - SSO_CLIENT_ID=vaultwarden
  - SSO_CLIENT_SECRET=the-secret-from-gatekeeper
```

Vaultwarden only accepts verified email addresses. Use Mark as verified on a person's page if needed. People still unlock their vault with their master password.

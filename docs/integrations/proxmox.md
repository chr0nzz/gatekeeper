---
title: Proxmox VE
description: Sign in to Proxmox VE with GateKeeper.
---

Proxmox VE adds GateKeeper as an OpenID Connect realm (a place Proxmox checks sign-ins against).

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - add the app in GateKeeper

Easiest: open **Apps > Setup guides > Applications**, pick the app, type its address and click **Add Proxmox VE to GateKeeper**. It makes the app with these values and fills the secret into the next step.

Or add it by hand: in the admin panel open **Add**, then **App**.

| Field | Value |
|---|---|
| Name | `Proxmox VE` |
| Client ID | `proxmox` |
| Client secret | Make one and copy it |
| Username sent to the app | Username |

Where to send people after sign-in, with your own address instead of `https://pve.example.com:8006`:

```
https://pve.example.com:8006
```

## Step 2 - Datacenter > Permissions > Realms > Add > OpenID Connect Server

| Setting | Value |
|---|---|
| Issuer URL | `https://auth.example.com` |
| Realm | `gatekeeper` |
| Client ID | `proxmox` |
| Client key | The secret from GateKeeper |
| Username claim | `username` |
| Scopes | `openid email profile` |
| Autocreate users | On |

The redirect address is the address you open Proxmox at, with its port and no path. New people sign in as name@gatekeeper and have no rights until you give them some.

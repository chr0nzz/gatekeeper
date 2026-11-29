---
title: Apps
description: See every app, who can open it, and who opened it last.
---

`/apps` lists your OIDC clients and the apps behind ForwardAuth.

## Where apps come from

OIDC clients appear when you create them. A ForwardAuth app appears the first time a signed-in user opens it, if its domain is covered by your cookie domain or **Protected app domains** in Settings.

## Rules

Link an app to a policy to limit who can open it. **Open to everyone** means every signed-in user can.

For ForwardAuth apps, GateKeeper finds the app from the `X-Forwarded-Host` header. If the proxy address also has `?policy=`, the user must be in both policies. The proxy must call GateKeeper directly, not through the GateKeeper domain, and must set that header itself.

## Keys

A key means the user is in the app's policy. Click a slot to give or take one. If the policy covers other apps too, GateKeeper asks whether to change all of them or give this app its own policy.

Taking a key also ends the user's OIDC tokens for that app.

## Asking for a key

Users see the apps they can open on their home page and can ask for the others. Requests appear at the top of `/apps`. Tick **Hidden** to keep an app off the home page. Turn asking off in Settings.

## Last opened

ForwardAuth records the time at most once every 5 minutes for each user and app. OIDC records each sign-in.

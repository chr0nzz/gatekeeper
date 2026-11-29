---
title: Apps
sub: and keys.
description: Every app, who can open it, and who opened it last.
---

`/apps` lists your OIDC apps and the apps behind forward-auth (your proxy asking GateKeeper before it opens an app).

## Where apps come from

- **OIDC apps** appear when you [add them](/admin/managing-clients).
- **Forward-auth apps** appear the first time someone opens them, if their domain is covered by your cookie domain or by **System**, **Allowed redirects**.

## Keys

Link an app to a [rule](/admin/policies), and only people in that rule have a key. An app without a rule is open to everyone who can sign in.

Click a slot on the People page, on a person, or under **Who has a key** on the app, to give a key or take it back.

- If the rule covers other apps too, GateKeeper asks whether to change all of them or give this app its own rule.
- Taking a key from an OIDC app ends the person's tokens for it.

## Forward-auth and rules

GateKeeper finds the app from the `X-Forwarded-Host` header your proxy sends. If the address in your proxy also has `?policy=`, the person must be in both rules.

::: warning
The proxy must set `X-Forwarded-Host` itself and call GateKeeper directly, not through the GateKeeper domain. Keep `?policy=` on apps that matter most.
:::

Removing a forward-auth app from the list also removes its link to the rule. It comes back without a rule the next time someone opens it.

## Asking for a key

People see the apps they can open on their home page and can ask for the others. Requests appear at the top of `/apps`.

- Tick **Hide from users** to keep an app off the home page.
- Turn asking off under **System**, **Sign-up**.

## Icons

Open an app and paste an image address, or upload a file of up to 512 KB. [selfh.st/icons](https://selfh.st/icons/) has most self-hosted apps. GateKeeper keeps its own copy. It does not download from private addresses, so upload those.

## Last opened

Forward-auth records the time at most once every 5 minutes for each person and app. OIDC records every sign-in.

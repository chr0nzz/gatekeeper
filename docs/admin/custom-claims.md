---
title: Extra
sub: claims.
description: Send an app more about a person.
---

A claim is a field in the token an app receives. Add one when an app expects a field GateKeeper does not send.

Open the app, then **Extra claims**. Choose a name (letters, digits and underscores) and a value:

| Value | What is sent |
|---|---|
| User ID | The person's ID, the same as `sub` |
| Email | Their email address |
| Name | Their name, or nothing |
| Groups | The list of their groups, under another name |
| A fixed value | The same text for everyone |

It is in the ID token and the userinfo answer the next time the app asks.

::: warning Before v1.1.0
Extra claims were saved but not sent. They start to work when you update, so check the ones you have.
:::

These names cannot be used: `sub`, `email`, `email_verified`, `iss`, `aud`, `exp`, `iat`, `nbf`, `auth_time`, `nonce`, `acr`, `amr`, `azp`, `at_hash`, `c_hash`, `jti`, `sid`, `act`, `client_id`.

A claim named `name`, `preferred_username` or `groups` replaces the one GateKeeper sends.

## Example: Grafana

Add a claim named `role` with the fixed value `Viewer` to make everyone a viewer. To use groups instead, see [Groups](/admin/groups).

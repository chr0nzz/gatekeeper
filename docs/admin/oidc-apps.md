---
title: OIDC
sub: apps.
description: Add an app that signs people in through GateKeeper.
---

OIDC (OpenID Connect) is a standard that lets an app send people to GateKeeper to sign in.

## Addresses

| Name in the app | Address |
|---|---|
| Discovery | `https://auth.example.com/.well-known/openid-configuration` |
| Issuer | `https://auth.example.com` |
| Authorization | `https://auth.example.com/authorize` |
| Token | `https://auth.example.com/oauth/token` |
| User info | `https://auth.example.com/userinfo` |
| Keys (JWKS) | `https://auth.example.com/keys` |
| Sign-out | `https://auth.example.com/end_session` |

Most apps only need the discovery address.

## Add an app

Open **Add**, then **App**.

| Field | Meaning |
|---|---|
| Name | Shown on the sign-in page and on the home page |
| Client ID | A short public name, such as `grafana`. Lowercase letters, digits, dashes and underscores. It cannot be changed later. |
| Client secret | The app's password. Copy it now, it is not shown again. |
| Where to send people after sign-in | The app's callback addresses, also called redirect URIs. One per line, exactly as the app gives them. |
| Who may open it | A [rule](/admin/rules), or everyone |
| Icon address | An image on the web. You can upload one after adding the app. |

Then copy the discovery address, client ID and secret into the app.

## Change an app

Open the app. You can change everything except the client ID. **Make one** next to the secret makes and copies a new secret. Save to use it.

**Check the setup** looks for common mistakes and lets you try the sign-in.

## Usernames

**Username sent to the app**, on the app's Connection tab, chooses what goes in `preferred_username` (the claim most apps use as the account name):

| Choice | Sent |
|---|---|
| Email | The email address |
| Username | The person's [username](/admin/people#usernames), or their email address if they have none |

New apps start on **Username**. Apps added before v1.1.1 stay on **Email**, so nobody's account changes. Changing it later can make the app see people as new.

## Redirect addresses

They must match exactly, including the path. Use HTTPS, except for `http://localhost` while you test.

Phone and desktop apps use their own kind of address, such as `app.immich:///oauth-callback`. Add it like any other. One app can have both kinds.

## Delete an app

Nobody can sign in to it any more. Its tokens stop working at once.

## Machine access

Machine access lets a service sign in as itself, without a person. This is the OAuth client credentials grant.

Open the app, then **Machine access**, and enter the scopes it may ask for, separated by spaces. Empty turns it off.

```bash
curl -X POST https://auth.example.com/oauth/token \
  -u "my-client:my-secret" \
  -d "grant_type=client_credentials" \
  -d "scope=openid email"
```

The token lasts 15 minutes, and its `sub` is the client ID.

## Check a token

A service can ask GateKeeper whether a token is valid, with its own client ID and secret. This is [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662) token introspection.

```bash
curl -X POST https://auth.example.com/oauth/introspect \
  -u "my-client:my-secret" \
  -d "token=<access_token>"
```

A valid token returns `"active": true` with the person's ID and email. Any other returns `"active": false`.

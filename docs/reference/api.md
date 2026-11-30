---
title: API
sub: addresses.
description: Every address GateKeeper answers on.
---

## Sign-in

| Method | Path | What it is |
|---|---|---|
| `GET` `POST` | `/login` | Sign in |
| `GET` `POST` | `/login/otp` | Email code |
| `GET` `POST` | `/login/totp` | Authenticator code |
| `GET` `POST` | `/login/totp/recovery` | Recovery code |
| `POST` | `/login/passkey/begin` | Start a passkey sign-in |
| `POST` | `/login/passkey/finish` | Finish a passkey sign-in |
| `POST` | `/login/qr/begin` | Make a QR code |
| `GET` | `/login/qr/poll` | Check whether the QR code was approved |
| `GET` `POST` | `/login/qr/approve` | Approve it on the phone |
| `GET` | `/auth/social/:provider/begin` | Start a social sign-in |
| `GET` `POST` | `/register` | Make an account |
| `GET` `POST` | `/forgot-password` | Ask for a reset email |
| `GET` `POST` | `/reset-password` | Set a new password |
| `POST` | `/logout` | Sign out |

## Your pages

| Method | Path | What it is |
|---|---|---|
| `GET` | `/` | Home |
| `GET` | `/security` | Security |
| `GET` | `/devices` | Devices and accounts |
| `GET` | `/profile` | Name and picture |
| `GET` `POST` | `/apps/ask` | Ask for a key |
| `GET` `POST` | `/profile/password` | Change the password |
| `GET` `POST` | `/profile/totp/enroll` | Set up the authenticator |
| `GET` `POST` | `/profile/totp/recovery-codes` | New recovery codes |
| `GET` `POST` | `/profile/totp/disable` | Remove the authenticator |
| `GET` | `/register/passkey` | Add a passkey |

## Forward-auth

| Method | Path | What it is |
|---|---|---|
| `GET` | `/auth/verify` | `200` with the headers below, a redirect to the sign-in page without a session, `403` without a key. `?rule=` (`?policy=` before v1.0.2) names a [rule](/admin/rules). |

| Header | Value |
|---|---|
| `X-Auth-User` | The person's ID |
| `X-Auth-Email` | Their email address |
| `X-Auth-Groups` | Their groups, separated by commas. Left out if there are none. |
| `Authorization` | Only when the rule signs in to the app for them |

## OIDC

| Method | Path | What it is |
|---|---|---|
| `GET` | `/.well-known/openid-configuration` | Discovery |
| `GET` `POST` | `/authorize` | Authorization |
| `POST` | `/oauth/token` | Tokens |
| `POST` | `/oauth/introspect` | Check a token |
| `POST` | `/revoke` | End a token |
| `GET` `POST` | `/userinfo` | User info |
| `GET` | `/keys` | Public keys |
| `GET` `POST` | `/end_session` | Sign out |

## Admin

The admin panel is on its own port (`ADMIN_PORT`, normally `8283`). Its pages need an admin session. The addresses an [API key](/admin/api-key) can read start with `/api`.

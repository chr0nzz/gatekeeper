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

## Phone app

The app sends its token in the `Authorization` header as `Bearer`. It does not use cookies. Answers are JSON (a plain text format for data). Errors look like `{"error": "..."}`.

| Method | Path | What it is |
|---|---|---|
| `GET` | `/app/info` | Tells the app that this is GateKeeper |
| `GET` `POST` | `/app/authorize` | Asks whether to sign in to the app |
| `POST` | `/app/api/token` | Swaps a sign-in code for a token |
| `POST` | `/devices/add` | Makes a QR code for a phone |
| `POST` | `/devices/add/status` | Checks whether a phone scanned it |
| `POST` | `/devices/add/answer` | Lets the phone in, or not |
| `GET` | `/app/pair` | Where the QR code points |
| `POST` | `/app/api/pair` | The phone scanned the code |
| `POST` | `/app/api/pair/poll` | The phone checks for the answer. With `answer` set to `yes` it signs in, with `no` it stops |
| `GET` `POST` | `/app/open` | Opens a page in the browser from the app |
| `GET` | `/app/api/state` | Everything the app shows |
| `POST` | `/app/api/open` | Makes a link for `/app/open` |
| `POST` | `/app/api/name` | Saves the name |
| `POST` | `/app/api/avatar` | Gets the Gravatar picture |
| `POST` | `/app/api/ask` | Asks for a key |
| `POST` | `/app/api/password` | Changes the password |
| `POST` | `/app/api/qr` | Shows which browser made a Phone QR code |
| `POST` | `/app/api/qr/approve` | Approves it |
| `POST` | `/app/api/totp/begin` | Starts setting up the authenticator |
| `POST` | `/app/api/totp/confirm` | Turns it on |
| `POST` | `/app/api/totp/codes` | Makes new recovery codes |
| `POST` | `/app/api/totp/remove` | Removes the authenticator |
| `DELETE` | `/app/api/passkeys/:id` | Removes a passkey |
| `DELETE` | `/app/api/sessions/:id` | Signs out a device |
| `POST` | `/app/api/sessions/others` | Signs out every other device |
| `DELETE` | `/app/api/accounts/:id` | Disconnects a social account |
| `POST` | `/app/api/logout` | Signs out the app |

## Forward-auth

| Method | Path | What it is |
|---|---|---|
| `GET` | `/auth/verify` | `200` with the headers below, a redirect to the sign-in page without a session, `403` without a key. `?rule=` (`?policy=` before v1.1.0) names a [rule](/admin/rules). |

| Header | Value |
|---|---|
| `X-Auth-User` | The person's ID |
| `X-Auth-Email` | Their email address |
| `X-Auth-Username` | Their username. Empty if they have none. |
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

---
title: Rate
sub: limits.
description: What slows down someone who guesses.
---

GateKeeper applies rate limits at several points in the authentication flow to slow down automated attacks.

## Login - IP-based limit

The login endpoint (`POST /login`) tracks failed attempts per client IP address.

| Limit | Window | Action on breach |
|---|---|---|
| 20 failed attempts | 15 minutes | All further attempts from that IP return an error until the window resets |

The counter increments on every response that would have said "Invalid credentials" - wrong password, unknown email, or disabled account. Successful logins do not increment it.

The limit is enforced before any database lookup, so it also slows credential-stuffing attacks where the attacker does not know which emails are registered.

The window is in-memory and resets when the server restarts. There is no persistent block - the window is rolling.

The address of the visitor comes from your proxy. Set [`TRUSTED_PROXIES`](/reference/env-vars) to choose which proxies may give it.

## Code requests and sign-up - IP-based limit

| Limit | Window | Action on breach |
|---|---|---|
| 20 requests for a code without a password, or new accounts | 15 minutes | Error returned; password sign-in still works |

Codes that are used to sign in do not count.

## Admin login - IP-based limit

| Limit | Window | Action on breach |
|---|---|---|
| 10 failed attempts | 15 minutes | All further attempts from that IP return an error until the window resets |

## OTP - issuance limit

To prevent OTP spam and mail server abuse, each user can request at most 3 new OTP codes within a 10-minute window. Codes after a password and codes for signing in without one are counted apart.

| Limit | Window | Action on breach |
|---|---|---|
| 3 OTP requests per user | 10 minutes | Error returned; no code is generated or sent |

## OTP and TOTP - verification lockout

After too many wrong codes are submitted, that way of signing in is temporarily locked. Wrong codes after a password and wrong codes for signing in without one are counted apart.

| Limit | Window | Lockout duration |
|---|---|---|
| 5 failed OTP attempts | 10 minutes (sliding) | 10 minutes |
| 5 failed TOTP attempts | 10 minutes (sliding) | 10 minutes |

The window is sliding: it resets when 10 minutes have passed since the first failed attempt in the current window. Lockout state is stored in the database and survives server restarts.

During lockout, even a correct code is rejected. This is intentional - it prevents an attacker from succeeding on the 6th attempt by simply waiting for the right code.

## Password reset - rate limit

Password reset emails are rate-limited to prevent abuse of the mail sender.

| Limit | Scope | Window |
|---|---|---|
| 3 reset emails | Per email address | 1 hour |
| 10 reset emails | Per IP address | 1 hour |

When the limit is hit, the endpoint still responds as if an email was sent - it just silently drops the request. This prevents confirming whether an address is registered.

## Password change

| Limit | Scope | Window |
|---|---|---|
| 20 wrong passwords | Per session | 15 minutes |
| 100 wrong passwords | Per person | 15 minutes |

A right password does not count. Wrong ones are in the [log](/admin/log).

## Phone app - IP-based limit

| Limit | Window | Action on breach |
|---|---|---|
| 20 sign-in codes or pairing codes that do not work | 15 minutes | Error returned until the window resets |

## What is not rate limited

- Passkey registration (requires an active session)

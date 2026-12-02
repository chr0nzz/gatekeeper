---
title: OIDC
sub: security.
description: How tokens are signed and ended.
---

## PKCE

PKCE (an extra check that stops a stolen code from being used) is checked whenever an app uses it. Turn it on in apps that have the choice. Apps must also send their client secret.

## Implicit flow disabled

The implicit flow puts tokens in the address bar, where they end up in history and logs. GateKeeper does not support it.

## Signing keys

OIDC tokens are signed with 2048-bit RSA keys using the RS256 algorithm (RSA with SHA-256).

A key is retired 30 days after it was created and replaced with a freshly generated one. GateKeeper checks hourly, so a restart is never needed for rotation to happen. Only one key signs tokens at a time.

A retired key keeps being published for another 48 hours so that tokens it signed still verify. Access and ID tokens live 15 minutes, so this is far longer than any token can outlast its key. Once that window passes the retired key is deleted.

Public keys are published at `/keys` in JSON Web Key Set (JWKS) format, including retired keys still inside their window. Any client can fetch this to verify token signatures without contacting GateKeeper for each request.

**System**, **Signing key** shows when the key was made and when it changes.

## Token lifetimes

Short-lived tokens limit the window an attacker has if a token is stolen.

| Token | Lifetime |
|---|---|
| Access token | 15 minutes |
| Refresh token | 30 days from the sign-in, or less if people must [sign in again](/admin/system#sessions) sooner |
| ID token | 15 minutes |

Only a hash (a one-way fingerprint) of each token is stored. Each refresh token works once and needs the client secret. It ends when the person is disabled, signed out everywhere, changes their password or loses the key. Using it issues a new access and refresh token and ends the old pair, so apps must save the new refresh token.

Disabling a user or revoking their sessions deletes their tokens right away. The userinfo and introspection endpoints stop accepting them immediately. An app that checks a token itself, without calling GateKeeper, keeps accepting it until it expires.

## Client authentication

Apps send their client ID and secret to the token address, with HTTP Basic or in the request body. Apps without a secret (public clients) are not supported.

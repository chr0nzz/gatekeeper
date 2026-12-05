---
title: Database
description: Every table GateKeeper makes.
---

GateKeeper uses one SQLite file. It updates the tables by itself when it starts.

Columns ending in `_at` are Unix times, in seconds.

## schema_migrations

Which updates of the database have run.

| Column | Type |
|---|---|
| `name` | TEXT, key |

## users

`totp_secret` is encrypted.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `email` | TEXT |
| `password_hash` | TEXT |
| `passwordless_enabled` | INTEGER |
| `force_password_change` | INTEGER |
| `totp_secret` | TEXT |
| `totp_enabled` | INTEGER |
| `disabled` | INTEGER |
| `created_at` | INTEGER |
| `updated_at` | INTEGER |
| `display_name` | TEXT |
| `avatar_data` | BLOB |
| `avatar_mime` | TEXT |
| `pending_approval` | INTEGER |
| `totp_last_step` | INTEGER |
| `email_verified` | INTEGER |
| `username` | TEXT, unique without capitals, empty is NULL |

## released_usernames

Usernames given up in the last 30 days, kept for the person who had them.

| Column | Type |
|---|---|
| `username` | TEXT, key |
| `user_id` | TEXT |
| `released_at` | INTEGER |

## admin_users

Admins are separate from people.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `email` | TEXT |
| `password_hash` | TEXT |
| `created_at` | INTEGER |
| `totp_secret` | TEXT |
| `totp_enabled` | INTEGER |
| `display_name` | TEXT |
| `api_key` | TEXT |
| `totp_last_step` | INTEGER |

## sessions

Who is signed in, and where.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `data` | TEXT |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |
| `last_seen` | INTEGER |
| `ip` | TEXT |
| `user_agent` | TEXT |
| `kind` | TEXT |

## admin_sessions

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `admin_id` | TEXT |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |

## otps

Email codes, as a keyed hash.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `code` | TEXT |
| `attempts` | INTEGER |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |
| `used` | INTEGER |
| `kind` | TEXT |

## totp_recovery_codes

Only a hash of each code.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `code_hash` | TEXT |
| `used` | INTEGER |
| `used_at` | INTEGER |
| `created_at` | INTEGER |

## passkeys

`user_id` starts with `admin:` for admins.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `name` | TEXT |
| `credential_id` | TEXT |
| `credential_data` | TEXT |
| `created_at` | INTEGER |
| `last_used` | INTEGER |

## webauthn_sessions

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `data` | TEXT |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |

## password_reset_tokens

Only a hash of each link.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `token_hash` | TEXT |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |
| `redeemed_at` | INTEGER |

## oidc_clients

OIDC apps. `redirect_uris` is a JSON list.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `client_id` | TEXT |
| `client_secret` | TEXT, encrypted |
| `redirect_uris` | TEXT |
| `name` | TEXT |
| `created_at` | INTEGER |
| `icon_url` | TEXT |
| `icon_data` | BLOB |
| `icon_mime` | TEXT |
| `policy_id` | TEXT |
| `credentials_scopes` | TEXT |
| `hidden` | INTEGER |
| `username_claim` | TEXT, `email` or `username` |

## oidc_auth_requests

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `client_id` | TEXT |
| `user_id` | TEXT |
| `redirect_uri` | TEXT |
| `state` | TEXT |
| `nonce` | TEXT |
| `scopes` | TEXT |
| `code_challenge` | TEXT |
| `code_challenge_method` | TEXT |
| `response_type` | TEXT |
| `done` | INTEGER |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |
| `code` | TEXT, a hash |
| `browser` | TEXT, a hash |

## oidc_signing_keys

`rotated_at` is empty for the key in use.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `private_key` | TEXT, encrypted |
| `algorithm` | TEXT |
| `created_at` | INTEGER |
| `rotated_at` | INTEGER |

## audit_log

The log. Rows older than you chose to keep are deleted.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `event` | TEXT |
| `user_id` | TEXT |
| `actor_id` | TEXT |
| `ip` | TEXT |
| `detail` | TEXT |
| `created_at` | INTEGER |

## otp_lockouts

| Column | Type |
|---|---|
| `user_id` | TEXT, key |
| `lockout_type` | TEXT, key |
| `attempts` | INTEGER |
| `locked_until` | INTEGER |
| `window_start` | INTEGER |

## reset_rate_limits

| Column | Type |
|---|---|
| `key` | TEXT, key |
| `key_type` | TEXT, key |
| `count` | INTEGER |
| `window_start` | INTEGER |

## settings

Secrets in it are encrypted.

| Column | Type |
|---|---|
| `key` | TEXT, key |
| `value` | TEXT |

## admin_passkeys

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `admin_id` | TEXT |
| `name` | TEXT |
| `credential_id` | TEXT |
| `credential_data` | TEXT |
| `created_at` | INTEGER |
| `last_used` | INTEGER |

## admin_pending_totp

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `admin_id` | TEXT |
| `expires_at` | INTEGER |

## trusted_devices

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `user_agent` | TEXT |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |
| `last_seen` | INTEGER |

## policies

Rules. `inject_password` is encrypted.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `name` | TEXT |
| `description` | TEXT |
| `created_at` | INTEGER |
| `inject_username` | TEXT |
| `inject_password` | TEXT |

## policy_members

People in a rule.

| Column | Type |
|---|---|
| `policy_id` | TEXT, key |
| `user_id` | TEXT, key |

## webhooks

Notifications. `url`, `token`, `password` and `topic` are encrypted.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `name` | TEXT |
| `type` | TEXT |
| `enabled` | INTEGER |
| `url` | TEXT |
| `token` | TEXT |
| `chat_id` | TEXT |
| `username` | TEXT |
| `password` | TEXT |
| `topic` | TEXT |
| `events` | TEXT |
| `created_at` | INTEGER |
| `local_network` | INTEGER |

## notifications

Notifications that were sent.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `webhook_id` | TEXT |
| `webhook_name` | TEXT |
| `event` | TEXT |
| `status` | TEXT |
| `detail` | TEXT |
| `error` | TEXT |
| `created_at` | INTEGER |
| `user_id` | TEXT |
| `ip` | TEXT |

## groups

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `name` | TEXT |
| `description` | TEXT |
| `created_at` | INTEGER |

## group_members

| Column | Type |
|---|---|
| `group_id` | TEXT, key |
| `user_id` | TEXT, key |

## invites

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `token_hash` | TEXT |
| `email` | TEXT |
| `note` | TEXT |
| `created_by` | TEXT |
| `used_at` | INTEGER |
| `expires_at` | INTEGER |
| `created_at` | INTEGER |

## client_claims

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `client_id` | TEXT |
| `claim_key` | TEXT |
| `value_source` | TEXT |
| `created_at` | INTEGER |

## social_accounts

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `provider` | TEXT |
| `provider_user_id` | TEXT |
| `provider_email` | TEXT |
| `created_at` | INTEGER |

## backups

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `name` | TEXT |
| `size` | INTEGER |
| `storage` | TEXT |
| `created_at` | INTEGER |

## qr_login_tokens

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `status` | TEXT |
| `oidc_request` | TEXT |
| `redirect_uri` | TEXT |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |
| `binding` | TEXT |
| `session_id` | TEXT |
| `device` | TEXT |
| `ip` | TEXT |

## app_grants

A phone app that is being signed in. Codes and secrets are stored as a hash.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `session_id` | TEXT |
| `status` | TEXT |
| `challenge` | TEXT |
| `secret` | TEXT |
| `number` | TEXT |
| `device` | TEXT |
| `ip` | TEXT |
| `expires_at` | INTEGER |

## handoff_tokens

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `target_host` | TEXT |
| `created_at` | INTEGER |
| `expires_at` | INTEGER |
| `used_at` | INTEGER |
| `session_id` | TEXT |

## oidc_tokens

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `auth_request_id` | TEXT |
| `client_id` | TEXT |
| `user_id` | TEXT |
| `access_token` | TEXT, a hash |
| `refresh_token` | TEXT, a hash |
| `scopes` | TEXT |
| `created_at` | INTEGER |
| `access_expires` | INTEGER |
| `refresh_expires` | INTEGER |
| `auth_time` | INTEGER |

## forward_apps

Apps behind forward-auth.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `host` | TEXT |
| `name` | TEXT |
| `policy_id` | TEXT |
| `hidden` | INTEGER |
| `created_at` | INTEGER |
| `icon_url` | TEXT |
| `icon_data` | BLOB |
| `icon_mime` | TEXT |

## app_access

When someone last opened an app.

| Column | Type |
|---|---|
| `user_id` | TEXT, key |
| `app_key` | TEXT, key |
| `last_at` | INTEGER |

## app_opens

When someone opened a forward-auth app, at most once every 15 minutes.

| Column | Type |
|---|---|
| `user_id` | TEXT, key |
| `app_key` | TEXT, key |
| `slot` | INTEGER, key |
| `at` | INTEGER |

## key_requests

People who asked for a key.

| Column | Type |
|---|---|
| `id` | TEXT, key |
| `user_id` | TEXT |
| `app_key` | TEXT |
| `created_at` | INTEGER |

## invite_policies

Rules an invite gives.

| Column | Type |
|---|---|
| `invite_id` | TEXT, key |
| `policy_id` | TEXT, key |

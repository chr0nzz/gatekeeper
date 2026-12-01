---
title: Log
sub: in plain words.
description: Every sign-in and every change.
---

`/log` shows what happened, newest first. Solid came in, red was refused, dashed is a change an admin made.

- Choose what to show, how many days, or search for a name, app or address.
- Click a person to open their page.
- **Download as CSV** saves it as a spreadsheet, with the event names below.

Entries are kept for 90 days. Change it under [System](/admin/system#sessions).

## Events

The names below are in the CSV file and in [notifications](/admin/notifications).

### Signing in

| Event | What happened |
|---|---|
| `login.success` | Sign-in completed. The detail says how: `password`, `passwordless`, `sso`, or `trusted-device` |
| `login.failure` | Wrong password or unknown email |
| `login.passkey` | User authenticated via passkey |
| `login.social` | User authenticated via a social provider |
| `login.qr` | User authenticated by scanning a QR code |
| `login.app` | Someone signed in to the phone app |
| `login.app_browser` | The phone app signed in the browser on the same phone |
| `password.change_refused` | Someone entered a wrong password while changing it |
| `login.handoff` | An existing sign-in reached a protected site on another domain |
| `forwardauth.denied` | A signed-in user was refused by a site's rule |
| `otp.sent` | Email OTP dispatched |
| `otp.send_failed` | The email code could not be sent |
| `otp.verified` | Email OTP accepted |
| `otp.failed` | Wrong OTP code |
| `totp.enrolled` | Authenticator app enrolled |
| `totp.verified` | Authenticator code accepted |
| `totp.failed` | Wrong authenticator code |
| `totp.recovery_used` | Recovery code consumed |
| `totp.recovery_renewed` | New recovery codes were made |
| `totp.revoked` | TOTP enrollment removed |
| `passkey.registered` | New passkey added |
| `passkey.revoked` | Passkey removed |
| `password.changed` | Password updated |
| `password.reset_requested` | Reset link sent |
| `password.reset_completed` | Password reset via link |
| `password.reset_invalid` | Invalid or expired reset token used |
| `session.revoked` | Session terminated |

### Changes

| Event | What happened |
|---|---|
| `admin.login` | Admin signed in with password |
| `admin.login.passkey` | Admin signed in with passkey |
| `admin.login_failed` | Admin login attempt failed |
| `admin.logout` | Admin signed out |
| `admin.password_set` | Admin set a user's password directly |
| `admin.setup` | First admin created |
| `admin.profile_updated` | Admin changed their display name |
| `key.requested` | User asked for a key |
| `key.given` | User can open an app |
| `key.taken` | User can no longer open an app |
| `key.request_declined` | Request for a key declined |
| `app.updated` | App renamed, hidden, or linked to a rule |
| `app.deleted` | ForwardAuth app removed from the list |
| `passkey.asked` | User was emailed and asked to add a passkey |
| `client.created` | App added |
| `client.updated` | App changed |
| `client.deleted` | App deleted |
| `policy.created` | Rule made |
| `policy.deleted` | Rule deleted |
| `policy.member_added` | Person added to a rule |
| `policy.member_removed` | Person taken out of a rule |
| `policy.sign_in_set` | App sign-in set |
| `policy.sign_in_cleared` | App sign-in removed |
| `settings.updated` | Settings saved |
| `social.settings_updated` | Social login settings saved |
| `backup.settings_updated` | Backup settings saved |
| `webhook.created` | Notification added |
| `webhook.updated` | Notification changed |
| `webhook.toggled` | Notification turned on or off |
| `webhook.tested` | Test message sent |
| `webhook.deleted` | Notification deleted |
| `user.renamed` | Name changed by an admin |
| `user.unlocked` | Lock after wrong codes removed |
| `user.devices_forgotten` | Trusted devices forgotten |
| `user.passwordless_changed` | Passwordless sign-in turned on or off |
| `user.created` | New user account created |
| `user.disabled` | Account disabled |
| `user.enabled` | Account re-enabled |
| `user.deleted` | User account permanently deleted |
| `login.qr_approved` | A phone approved a sign-in |
| `admin.api_key_rotated` | A new API key was made |
| `admin.api_key_denied` | An API key was used where it may not be |
| `admin.admin_created` | Someone was made an admin |
| `admin.admin_deleted` | An admin was deleted |
| `session.oidc_logout` | Signed out from an app |
| `user.registered` | Made an account |
| `user.pending` | Asked for an account |
| `user.register_duplicate` | Tried to make a second account |
| `user.approved` | Account approved |
| `user.rejected` | Account request declined |
| `social.linked` | Social account connected |
| `social.unlinked` | Social account disconnected |
| `backup.created` | Backup made |
| `backup.restored` | Backup chosen to restore |
| `backup.uploaded` | Backup file uploaded to restore |
| `backup.deleted` | Backup deleted |
| `client.claim_added` | Extra claim added |
| `client.claim_removed` | Extra claim removed |
| `group.created` | Group made |
| `group.deleted` | Group deleted |
| `invite.created` | Invite made |
| `invite.revoked` | Invite deleted |

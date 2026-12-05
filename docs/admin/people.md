---
title: People
sub: and their keys.
description: Add people, see how they sign in, and give them keys to apps.
---

`/people` shows every person and every app. A slot is one person and one app.

| Slot | Meaning |
|---|---|
| Solid | Opened the app today |
| Filled | Has a key |
| Dotted | The app is open to everyone |
| Dashed | No key |

Click a slot to give a key or take it back. See [Apps and keys](/admin/apps).

## Add a person

Open **Add**, then **Person**.

- **With a password**: you choose a first password. It must follow your [password rules](/security/password-policy), and they change it at the first sign-in.
- **Email code only**: no password. They sign in with a code sent by email.

A [username](#usernames) is optional.

You can also send an [invite](/admin/invites), or let people [sign up](/admin/sign-up).

## A person's page

Click a name to see the apps they can open, how they sign in, and where they are signed in.

| Action | What happens |
|---|---|
| Edit name | Changes the name shown here and sent to apps |
| Username | Sets or changes their [username](#usernames) |
| Groups | Adds or removes [groups](/admin/groups) |
| Email a reset | Sends a link to set a new password. It works for 30 minutes. |
| Set a password | Signs them out everywhere. They choose a new password at the next sign-in. |
| Sign in without a password | Lets an email code be enough on its own. Someone with an authenticator enters that code too. |
| Mark as verified | Tells apps that the email address belongs to this person |
| Ask for a passkey | Emails them a link to add one |
| Make an admin | Makes a separate admin account with its own password |
| Remove a passkey or authenticator | They can set up a new one |
| Sign out | One device, or everywhere |
| Disable | Signs them out and stops them signing in. You can undo it. |
| Delete | Removes the account, its keys and its sign-in methods. You type the email to confirm. |

## Locked accounts

Five wrong codes in 10 minutes lock an account for 10 minutes. **Unlock** on the person's page ends it early.

## Waiting for you

People who asked for an account appear at the top of the page, with **Approve** and **Decline**. Requests for a key are on the Apps page.

## Verified email

Some apps only let people in with a verified email address. An address is verified when someone:

- enters a code sent to it
- sets a new password with a link sent to it
- signs in with a social account that has the same verified address

You can also mark it as verified yourself.

## Usernames

Some apps want a short username, such as `sam`, instead of an email address. Only admins can set one, on the person's page. People see theirs next to their email on Home, but cannot change it.

- Lowercase letters, digits, dot, dash and underscore, 2 to 32 of them.
- Each username belongs to one person. Capitals do not count, so `Sam` and `sam` are the same.
- The page suggests one from the email address. Nothing is set until you save.
- When someone changes or loses a username, or is deleted, nobody else can take it for 30 days. Their accounts in other apps stay safe from a newcomer with the same name.

Apps that go by username see a changed username as a new person.

OIDC apps get the username in `preferred_username` when the app's **Username sent to the app** is set to **Username**. See [OIDC apps](/admin/oidc-apps#usernames). Forward-auth apps get it in the `X-Auth-Username` header.

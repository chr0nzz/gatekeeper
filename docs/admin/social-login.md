---
title: Social
sub: login.
description: Let people sign in with GitHub, Google or Discord.
---

Open **System**, then **Social login**.

1. Make an app at the provider. **Where to find these** on the page says where.
2. Paste the address shown on the page into the provider, as its callback address.
3. Copy the client ID and secret back, tick **On**, and save.

| Provider | Where | Callback address |
|---|---|---|
| GitHub | Settings, Developer settings, OAuth Apps | `https://auth.example.com/auth/social/github/callback` |
| Google | [Google Cloud console](https://console.cloud.google.com/), APIs and Services, Credentials | `https://auth.example.com/auth/social/google/callback` |
| Discord | [Developer portal](https://discord.com/developers/applications), OAuth2 | `https://auth.example.com/auth/social/discord/callback` |

## What happens at sign-in

- **The account is connected**: they are signed in.
- **The email belongs to someone here**: they must sign in to that account first, within 10 minutes. Then it is connected.
- **Nobody has that email**: your [sign-up](/admin/registration) choice decides.

| Sign-up | Result |
|---|---|
| Closed or by invite | Refused |
| Open | An account is made |
| By approval | An admin must approve it |

People with an authenticator still enter a code. Allowed email domains apply too.

## Connect and disconnect

People connect accounts on their [Devices](/auth/profile) page. The last way to sign in cannot be disconnected.

## Environment variables

You can set these instead of typing them in. They are read once, on the first start. You still turn the provider on in the admin panel.

`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`

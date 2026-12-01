---
title: Android and
sub: iPhone.
description: The GateKeeper app for your phone and tablet.
---

The app shows your own pages: your apps, your security, your devices. It also scans sign-in codes, so you can sign in on another screen with your phone.

## Get the app

<div style="display:flex;flex-wrap:wrap;gap:12px">
<a href="https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22dev.xyzlab.gatekeeper%22%2C%22url%22%3A%22https%3A%2F%2Fgithub.com%2Fchr0nzz%2Fgatekeeper%22%2C%22author%22%3A%22chr0nzz%22%2C%22name%22%3A%22GateKeeper%22%2C%22additionalSettings%22%3A%22%7B%5C%22fallbackToOlderReleases%5C%22%3Atrue%2C%5C%22filterReleaseTitlesByRegEx%5C%22%3A%5C%22%5Emobile-v%5C%22%2C%5C%22versionExtractionRegEx%5C%22%3A%5C%22%5Emobile-v%28.%2B%29%24%5C%22%2C%5C%22matchGroupToUse%5C%22%3A%5C%22%241%5C%22%7D%22%7D"><img src="/badges/get-it-on-obtainium.png" alt="Get it on Obtainium" style="height:48px"></a>
<a href="https://apps.apple.com/us/app/gatekeeper-by-xyzlab/id6841236949"><img src="/badges/download-on-the-app-store.svg" alt="Download on the App Store" style="height:48px"></a>
</div>

On Android, use Obtainium, an app that installs and updates apps from GitHub. Or download the APK (the Android install file) from [GitHub](https://github.com/chr0nzz/gatekeeper/releases?q=mobile). It is not on Google Play yet.

On iPhone and iPad, get it from the App Store.

It works with Android 13 or newer and iOS 18 or newer. Your server needs GateKeeper v1.1.0 or newer.

## Sign in by address

1. Enter the address of your GateKeeper, such as `auth.example.com`.
2. Your sign-in page opens in the browser. Use any way you like: passkey, password, email code, phone QR or social login.
3. Tap **Yes, sign in**.

The address must use HTTPS (an encrypted connection). On your own network, Android 17 and newer ask whether the app may reach local devices.

The app does not make accounts. If you need one, make it in the browser first. See [Sign-up](/admin/sign-up).

## Add a phone by QR

1. On a computer that is signed in, open **Devices** and choose **Add a phone**.
2. In the app, choose **Scan QR** and scan the code. It works once, for 2 minutes.
3. The app asks whether the address is yours.
4. Both screens show the same number. Say yes on the computer.
5. The app shows the email address it signs in. Say yes if it is yours.

## Sign in on another screen

1. On the other screen, choose **Phone QR**.
2. In the app, tap the scan button and scan the code.
3. Check the browser and address it shows, then tap **Yes, sign in**.

## Settings

Under **More**:

| Setting | What it does |
|---|---|
| Theme | Light, dark, or like the phone |
| Open apps in the browser | Opens apps in your browser instead of inside the app |
| App lock | Asks for your fingerprint, face or screen lock after a minute away |

## Try it without a server

**Try demo** on the first screen shows the app with made-up data. Nothing is sent.

## Signing out

**Sign out** under **More** ends the app's session. Browsers you opened from the app stay signed in until you sign them out under **Devices**. An admin can end the app's session too.

How long the app stays signed in is set under [System](/admin/system#sessions). See also [Sessions](/security/session-security) and [Privacy](/privacy).

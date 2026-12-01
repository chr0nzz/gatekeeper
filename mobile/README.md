# GateKeeper apps

| Folder | What |
|---|---|
| `android` | Kotlin and Compose. Android 13 or newer. |
| `ios` | Swift and SwiftUI. iOS 18 or newer. |
| `store` | Texts for the app stores |

How to use them: https://gatekeeper.xyzlab.dev/getting-started/mobile-app

Both have a built-in demo, so you need no server to try a change.

## Android

Needs JDK 17 and the Android SDK platform 37.2.

```sh
cd mobile/android
./gradlew testDebugUnitTest lintDebug assembleDebug
```

## iOS

Needs Xcode 27 and [XcodeGen](https://github.com/yonaskolb/XcodeGen).

```sh
cd mobile/ios
xcodegen
open GateKeeper.xcodeproj
```

The server side is in `internal/ui/app.go`, `internal/ui/app_api.go` and `internal/auth/appgrant.go`. Its addresses are in the [API page](https://gatekeeper.xyzlab.dev/reference/api).

# Store files

Texts for the App Store and Google Play. Images are not kept in git.

| File | For |
|---|---|
| `apple/en-US/*.txt` | App Store Connect, app id 6841236949 |
| `apple/review-notes.txt` | App Review notes |
| `play/listing.md` | Play Console |

App Store: category Utilities, second category Productivity, free, age rating 4+ (answer no to everything), App Privacy "Data Not Collected", no login needed for review, uses only exempt encryption.

## Builds

Android, on the Linux machine:

```sh
cd mobile/android && ./gradlew testDebugUnitTest bundleRelease assembleRelease
```

It needs `keystore.properties` with the upload key. iOS is archived on the Mac:

```sh
cd mobile/ios && xcodegen
xcodebuild -project GateKeeper.xcodeproj -scheme GateKeeper -destination generic/platform=iOS -archivePath GateKeeper.xcarchive -allowProvisioningUpdates archive
```

Debug builds take launch options for screenshots. Android: `--ez demo true --ez plain true --es page security --es theme dark`. iOS: `-demo -plain -page security -theme dark`.

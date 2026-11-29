# Building from source

## Requirements

| | |
|---|---|
| macOS app | macOS 15+ with **Xcode 26 or later** (the SDK that provides the Liquid Glass APIs; older Macs fall back to material blur at runtime), Swift 6 |
| Android app | JDK 17 or newer (Android Studio's bundled JBR works), Android SDK platform 36, build-tools |
| Both | Git, a Bluetooth LE Mac and an Android phone to test with |

## One command

```bash
export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"   # or any JDK 17+
export ANDROID_HOME="$HOME/Library/Android/sdk"
./scripts/release.sh
```

This runs all tests, builds the universal Mac app (`dist/Fingo.app`, `.zip`, `.dmg`), builds the signed Android APK and writes `dist/SHA256SUMS.txt`.

## Mac only

```bash
cd macos && swift test                    # 24 tests
./scripts/package-mac.sh                  # dist/Fingo.app, signed with your Apple Development / Developer ID identity if present
./scripts/package-mac.sh --release        # also writes the .zip and .dmg
SIGN_IDENTITY=- ./scripts/package-mac.sh  # force ad-hoc signing (what public releases use)
```

Re-signing changes the app's identity, so macOS asks for Accessibility again after each rebuild unless you always sign with the same certificate.

## Android only

```bash
cd android
./gradlew testDebugUnitTest               # unit tests
./gradlew connectedDebugAndroidTest       # UI tests on a running emulator/device  (they reset the app's data!)
./gradlew assembleDebug                   # debug APK
./gradlew assembleRelease                 # signed release APK (needs a keystore, below)
```

### Release signing

Create your own key (never commit it) and a `signing/keystore.properties` file at the repo root:

```bash
mkdir -p signing && keytool -genkeypair -v -keystore signing/release.jks -alias fingo \
  -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Fingo"
cat > signing/keystore.properties <<EOF
storeFile=$PWD/signing/release.jks
storePassword=YOUR_PASSWORD
keyAlias=fingo
keyPassword=YOUR_PASSWORD
EOF
chmod 600 signing/*
```

`signing/` is git-ignored. Without it `assembleRelease` produces an unsigned APK.

## Notarized Mac builds (maintainers)

You need a paid Apple Developer ID. Export `SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"`, run `./scripts/package-mac.sh --release` (the script then enables the hardened runtime and the Bluetooth entitlement in `macos/Fingo.entitlements`), then submit the zip with `xcrun notarytool submit … --wait` and staple the ticket.

## Screenshots

`open dist/Fingo.app --args --show-settings` (also `--show-setup`, `--show-popover`) opens a specific window for capturing documentation images.

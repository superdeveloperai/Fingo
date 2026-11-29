#!/usr/bin/env bash
# One command: run every test, build the Mac app (zip + dmg) and the Android APK, write SHA256SUMS.txt into dist/.
# Android signing: put your keystore details in signing/keystore.properties (see docs/BUILDING.md).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; OUT="$ROOT/dist"; mkdir -p "$OUT"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$ROOT/macos/Sources/MacBioMenuBar/Info.plist")"

echo "== Mac tests";    (cd "$ROOT/macos" && swift test 2>&1 | grep -E "Executed [0-9]+ tests|error:" | tail -1)
echo "== Android unit tests"; (cd "$ROOT/android" && ./gradlew -q testDebugUnitTest)
# Public downloads are signed ad-hoc by default so no personal certificate details are embedded.
# Maintainers with a paid Developer ID can export SIGN_IDENTITY="Developer ID Application: ..." (then notarize).
echo "== Mac app";      SIGN_IDENTITY="${SIGN_IDENTITY:--}" "$ROOT/scripts/package-mac.sh" --release
echo "== Android APK";  (cd "$ROOT/android" && ./gradlew -q assembleRelease)
APK="$ROOT/android/app/build/outputs/apk/release/app-release.apk"
[[ -f "$APK" ]] || { echo "release APK missing (is signing/keystore.properties set up?)" >&2; exit 1; }
cp "$APK" "$OUT/Fingo-$VERSION-android.apk"
(cd "$OUT" && shasum -a 256 Fingo-"$VERSION"-android.apk Fingo-"$VERSION"-macOS.zip Fingo-"$VERSION"-macOS.dmg > SHA256SUMS.txt && cat SHA256SUMS.txt)

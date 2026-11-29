#!/usr/bin/env bash
# Builds dist/Fingo.app (universal: Apple Silicon + Intel). With --release also writes the .zip and .dmg.
# Set OUT_DIR to build somewhere else. Signs with your Apple Development / Developer ID identity if one exists (set SIGN_IDENTITY to choose),
# otherwise ad-hoc. Nothing is installed outside this folder and nothing needs sudo.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG="$ROOT/macos"; OUT="${OUT_DIR:-$ROOT/dist}"; APP="$OUT/Fingo.app"; TMP="$(mktemp -d)"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$PKG/Sources/MacBioMenuBar/Info.plist")"

swift build -c release --arch arm64 --arch x86_64 --product MacBioMenuBar --package-path "$PKG"
BIN="$(find "$PKG/.build" -path '*Products/Release/MacBioMenuBar' -type f | head -1)"
[[ -n "$BIN" ]] || { echo "build output not found" >&2; exit 1; }

rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/MacBioMenuBar"
cp "$PKG/Sources/MacBioMenuBar/Info.plist" "$APP/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Add :CFBundleIconFile string AppIcon" "$APP/Contents/Info.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :LSMinimumSystemVersion string 15.0" "$APP/Contents/Info.plist" 2>/dev/null || true
swift "$ROOT/scripts/make-icon.swift" "$TMP/AppIcon.iconset"
iconutil -c icns "$TMP/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns"

IDENTITY="${SIGN_IDENTITY:-$(security find-identity -v -p codesigning | awk -F'"' '/Developer ID Application|Apple Development/{print $2; exit}')}"
if [[ -n "$IDENTITY" && "$IDENTITY" != "-" ]]; then
  echo "Signing with: $IDENTITY"
  if [[ "$IDENTITY" == Developer\ ID\ Application* ]]; then
    # Distribution build: hardened runtime (required for notarization) + the Bluetooth entitlement.
    codesign --force --deep --options runtime --entitlements "$PKG/Fingo.entitlements" -s "$IDENTITY" "$APP"
  else
    codesign --force --deep -s "$IDENTITY" "$APP"
  fi
else
  echo "No signing identity found - ad-hoc signing (permissions must be re-granted after every rebuild)." >&2
  codesign --force --deep -s - "$APP"
fi
codesign --verify --deep --strict "$APP" && echo "Signature OK"
lipo -info "$APP/Contents/MacOS/MacBioMenuBar"

if [[ "${1:-}" == "--release" ]]; then
  ZIP="$OUT/Fingo-$VERSION-macOS.zip"; DMG="$OUT/Fingo-$VERSION-macOS.dmg"
  rm -f "$ZIP" "$DMG"; ditto -c -k --keepParent "$APP" "$ZIP"
  STAGE="$TMP/dmg"; mkdir -p "$STAGE"; cp -R "$APP" "$STAGE/"; ln -s /Applications "$STAGE/Applications"
  hdiutil create -quiet -volname "Fingo" -srcfolder "$STAGE" -ov -format UDZO "$DMG"
  echo "Wrote $ZIP and $DMG"
fi
echo "Built $APP (version $VERSION)"

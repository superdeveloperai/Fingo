# Install

Always download from this repository's **Releases** page and verify the checksum:

```bash
shasum -a 256 -c SHA256SUMS.txt     # run in the folder with the downloads
```

## macOS

Requirements: macOS 15 or later, Apple Silicon or Intel, Bluetooth LE (any Mac from the last decade).

1. Download `Fingo-<version>-macOS.dmg`, open it and drag **Fingo** to **Applications**.
   (The `.zip` contains the same app.)
2. **First launch.** Fingo is signed ad-hoc and is not notarized (that needs a paid Apple Developer ID), so macOS will say it can't verify the app. Either:
   - open **System Settings → Privacy & Security**, scroll to the message about *Fingo* and click **Open Anyway**; or
   - in Terminal: `xattr -dr com.apple.quarantine /Applications/Fingo.app`
3. A setup window guides you through Bluetooth, Accessibility, pairing a phone and (optionally) adding your Mac password. Each step opens the right System Settings pane for you.

Fingo lives in the menu bar (the fingerprint icon). Turn on **Start Fingo when I log in** in Settings so it is always ready.

> Upgrading: replace the app in Applications. Because each release is ad-hoc signed, macOS may ask you to allow **Accessibility** again; remove the old *Fingo* entry in System Settings → Privacy & Security → Accessibility and re-add it if it does not take effect.

### Uninstall (Mac)

Menu bar icon → Settings → **Unpair**, **Forget password**; quit Fingo; delete the app; optionally delete `~/Library/Logs/MacBioUnlock` and, in *Keychain Access*, the items named `com.macbiounlock.agent`.

## Android

Requirements: Android 9 (API 28) or later, an enrolled fingerprint, Bluetooth LE.

1. On the phone, download `Fingo-<version>-android.apk`.
2. Open it. Android will ask to allow installs from your browser or files app; allow it for this install.
3. Open **Fingo** and allow the Bluetooth permission when asked.

Check the APK's signature if you like: `apksigner verify --print-certs Fingo-<version>-android.apk`. All official releases carry the same signing certificate.

### Uninstall (Android)

In the app: Settings → **Forget this Mac**; then uninstall Fingo as usual.

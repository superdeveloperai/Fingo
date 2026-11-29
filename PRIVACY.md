# Privacy

**Fingo collects no data and makes no network connections.**

| | |
|---|---|
| Accounts | None. There is nothing to sign up for. |
| Analytics / telemetry / crash reporting | None. |
| Network | The apps do not use the internet. The Android app does not request the `INTERNET` permission. The Mac app makes no network calls. |
| Where data lives | Only on your Mac and your phone. |

## What is stored, and where

**On the Mac**
- Your paired phone's *public* key and a short fingerprint of it (macOS Keychain).
- Your Mac login password, **only if you choose to enable unlock**, in the Keychain with a device-only accessibility class. It is verified against your real account first and is never logged or transmitted.
- Settings (for example your distance preference) in the app's preferences.
- A local activity log (`~/Library/Logs/MacBioUnlock/`): events like "phone paired" and "unlocked", with timestamps. Entries are hash-chained so tampering is detectable. It never contains passwords, keys or challenges.

**On the phone**
- A signing key inside the Android Keystore (hardware-backed where available). It requires your fingerprint for every use and cannot be exported.
- The paired Mac's name, finish, picture and Bluetooth address, in the app's private storage.

## What goes over Bluetooth

Pairing messages (public values and proofs only) and then **AES-256-GCM-encrypted** unlock traffic between *your* two devices, including the small picture of your Mac. A nearby observer can still see that a Fingo Mac is advertising and that the same paired phone is talking to it (a stable key identifier is sent with each message), but not the contents. See [SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

## Permissions on Android

- **Bluetooth (scan / connect):** to find and talk to your Mac. On Android 11 and older the operating system itself requires the *location* permission before an app may scan for Bluetooth devices; Fingo requests it only for that reason, declares `neverForLocation` where supported, and never reads your location.
- **Biometric:** to ask Android to check your fingerprint. Fingo never receives fingerprint data.
- No internet, contacts, storage, microphone or camera access. Backups are disabled so the paired-Mac record is not copied to the cloud.

## Your fingerprint

Fingo never sees your fingerprint. Android's biometric system checks it and only then allows the phone's key to sign.

## Removing everything

Mac: menu bar icon → Settings → *Unpair*, *Forget password*, then delete the app and `~/Library/Logs/MacBioUnlock`.
Android: Settings → *Forget this Mac*, then uninstall the app.

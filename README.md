# Fingo

**Unlock your Mac with your Android phone's fingerprint.**

Pair once. After that, touch your phone's fingerprint sensor and your Mac signs you in. No typing, no cloud, no account, no internet connection at all.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-macOS%2015%2B%20%7C%20Android%209%2B-6366f1.svg)](#requirements)
[![Release](https://img.shields.io/badge/Release-v1.0.0-10b981.svg)](https://github.com/superdeveloperai/Fingo/releases/latest)

[Download for macOS](https://github.com/superdeveloperai/Fingo/releases/latest) · [Download for Android](https://github.com/superdeveloperai/Fingo/releases/latest) · [Website](https://superdeveloperai.github.io/Fingo/) · [Docs](docs/ARCHITECTURE.md)

<img src="docs/images/demo.gif" alt="Fingo: the macOS menu bar app next to an Android phone going from Connecting to Touch the sensor to Unlocked" width="620">

## Why Fingo

- **Fingerprint-gated.** Every unlock needs a fresh fingerprint on the phone. The signing key lives in the phone's secure hardware and can't be exported.
- **Private by design.** Everything runs over Bluetooth between your two devices. No servers, no accounts, no analytics.
- **Encrypted.** All Bluetooth traffic after pairing is AES-256-GCM encrypted. Either side refuses a message that isn't.
- **Your Mac password never travels.** It's stored only in the Keychain and typed locally, only while the screen is locked and the phone has just proven itself.
- **Looks like it belongs.** Liquid Glass on the Mac, Material 3 on Android. Your phone shows the real picture of your Mac and picks up its color.

## How it works

1. **Pair, once.** The Mac shows a 6-digit code. The phone and Mac run an ECDH key exchange and prove to each other that they know the code, without ever sending it over the air. Both derive a shared key for everything that follows.
2. **Unlock.** Tap the fingerprint button on the phone. The Mac sends a one-time, 20-second challenge tied to that specific Mac.
3. **Verify and sign in.** Your fingerprint unlocks the phone's key, which signs the challenge. The Mac checks the signature, checks the phone is close, confirms the screen is actually locked, and only then types your password.

Details: [Architecture](docs/ARCHITECTURE.md) · [Protocol](docs/protocol.md) · [Security model](docs/SECURITY-MODEL.md)

## Install

| Platform | Requirements | Get it |
|---|---|---|
| macOS | macOS 15+, Apple Silicon or Intel, Bluetooth LE | `Fingo-<version>-macOS.dmg` from [Releases](https://github.com/superdeveloperai/Fingo/releases/latest) |
| Android | Android 9+, an enrolled fingerprint, Bluetooth LE | `Fingo-<version>-android.apk` from [Releases](https://github.com/superdeveloperai/Fingo/releases/latest) |

The Mac build is signed ad-hoc, not with a paid Developer ID, so Gatekeeper will ask you to confirm the first launch:

```bash
xattr -cr /Applications/Fingo.app
```

or System Settings → Privacy & Security → Open Anyway. Check your download against `SHA256SUMS.txt` first.

Full steps: [docs/INSTALL.md](docs/INSTALL.md). Using it day to day: [docs/USING.md](docs/USING.md).

## Security

- ECDSA P-256 signatures from a hardware-backed, fingerprint-gated key, invalidated if the phone's fingerprints change.
- Single-use, 20-second challenges bound to the Mac's identity.
- Pairing code never transmitted; brute-force lockouts on both pairing and unlock.
- Proximity check, lock-screen guard, tamper-evident audit log.
- No third-party dependencies in the Mac app.

It hasn't been independently audited, and no software like this can stop someone who already has your unlocked phone and your finger. Read the full threat model in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md), and report issues privately through [SECURITY.md](SECURITY.md).

## Privacy

Fingo sends nothing anywhere. See [PRIVACY.md](PRIVACY.md).

## Build from source

```bash
git clone https://github.com/superdeveloperai/Fingo.git
cd Fingo
./scripts/release.sh
```

Produces the Mac app (`.zip`/`.dmg`), the Android APK, and `SHA256SUMS.txt` in `dist/`. Requirements: [docs/BUILDING.md](docs/BUILDING.md).

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Protocol](docs/protocol.md) · [Security model](docs/SECURITY-MODEL.md) · [Accessibility](docs/ACCESSIBILITY.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Changelog](CHANGELOG.md)

## Author

**Wasim Ahamad Samani**

[LinkedIn](https://linkedin.com/in/wasim-ahamad-samani-584b25282) · [GitHub](https://github.com/superdeveloperai) · [Buy me a coffee](https://buymeacoffee.com/wasimahamad)

## Disclaimer

Fingo is independent and not affiliated with Apple Inc. or Google LLC. Apple, Mac, macOS, Touch ID, Finder, and Liquid Glass are trademarks of Apple Inc.; Android is a trademark of Google LLC. The picture of your Mac is read from your own Mac at runtime and sent only to your own paired phone, never redistributed.

## License

[MIT](LICENSE)

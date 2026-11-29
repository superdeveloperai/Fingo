<div align="center">

# Fingo

**Unlock your Mac with your Android phone's fingerprint.**

Pair once. Then touch your phone's fingerprint sensor and your Mac signs you in — no typing, no cloud, no account.

<img src="docs/images/demo.gif" alt="Fingo demo: the Mac menu-bar app next to the phone going from Connecting to Touch the sensor to Unlocked" width="560">

<sub>Staged walkthrough (Android emulator, scripted states, in debug builds only). Full video: [docs/media/fingo-demo.mp4](docs/media/fingo-demo.mp4)</sub>

[**Download for Mac**](../../releases/latest) · [**Download for Android**](../../releases/latest) · [How it works](#how-it-works) · [Security](#security) · [Docs](#documentation)

</div>

---

## Why Fingo

- **Fingerprint-gated.** Every unlock needs a fresh fingerprint on the phone. The signing key lives in the phone's secure hardware and cannot be exported.
- **Private by design.** Everything happens over Bluetooth Low Energy between your two devices. No internet connection, no account, no analytics, no servers.
- **Your Mac password never travels.** It is stored only in your Mac's Keychain and typed locally, only while the screen is locked and the phone has just proved itself.
- **Looks like it belongs.** Native SwiftUI on the Mac with Liquid Glass, Material 3 on Android. Your phone even shows *your* Mac — the same picture and finish Finder shows — and takes on its colour.

## Screenshots

| Mac menu bar | Settings | First run |
|:---:|:---:|:---:|
| <img src="docs/images/mac-popover.png" width="250"> | <img src="docs/images/mac-settings.png" width="250"> | <img src="docs/images/mac-setup-welcome.png" width="250"> |

| Android — ready | Android — settings | Android — first run |
|:---:|:---:|:---:|
| <img src="docs/images/android-ready-dark.png" width="200"> | <img src="docs/images/android-settings-dark.png" width="200"> | <img src="docs/images/android-setup-dark.png" width="200"> |

Light mode is supported on both platforms (see [`docs/images`](docs/images)).

## How it works

1. **Pair (once).** The Mac shows a 6-digit code. You type it on the phone. The code is never sent over the air: both sides prove they know it with an ECDH key exchange and HMAC proofs, and the phone creates a hardware-backed key that requires your fingerprint.
2. **Unlock.** Tap the fingerprint button on the phone. The Mac sends a one-time, 20-second challenge bound to *that* Mac. Your fingerprint unlocks the phone's key, which signs the challenge.
3. **Verify and sign in.** The Mac checks the signature against the key it stored at pairing, checks the phone is close, confirms the screen really is locked, and only then types your password.

Details: [Architecture](docs/ARCHITECTURE.md) · [Protocol](docs/protocol.md) · [Security model](docs/SECURITY-MODEL.md)

## Install

| Platform | Requirements | Get it |
|---|---|---|
| **macOS** | macOS 15 or later, Apple Silicon or Intel, Bluetooth LE | `Fingo-<version>-macOS.dmg` (or `.zip`) from [Releases](../../releases/latest) |
| **Android** | Android 9 (API 28)+, fingerprint sensor enrolled, Bluetooth LE | `Fingo-<version>-android.apk` from [Releases](../../releases/latest) |

Step-by-step guides: [Install](docs/INSTALL.md) · [Using Fingo](docs/USING.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)

> **Heads-up:** the Mac download is signed ad-hoc, not with a paid Apple Developer ID, and is not notarized, so macOS Gatekeeper will ask you to confirm the first launch. [Here is how](docs/INSTALL.md#macos). Verify your download against `SHA256SUMS.txt` first.

## Security

Fingo is built so that a stolen phone, a sniffed Bluetooth session, or a replayed message cannot unlock your Mac:

- ECDSA P-256 signatures from a hardware-backed, fingerprint-gated, attested key (invalidated if fingerprints change)
- Everything after pairing is **AES-256-GCM encrypted** with a per-pairing key (Android Keystore on the phone, Keychain on the Mac); cleartext is refused
- Single-use 20-second challenges bound to the Mac's identity; the phone refuses any other Mac
- Pairing code never transmitted (ECDH + HMAC), brute-force lockout, rate limits, replay protection
- Proximity check; real unlock only while the screen is locked; tamper-evident audit log
- No third-party dependencies in the Mac app

**It is not magic and it has not been independently audited.** Advertising and a stable key identifier remain visible, the channel has no forward secrecy yet, and the design cannot stop someone who can both hold your unlocked phone *and* use your fingerprint. Read the honest threat model in [SECURITY-MODEL.md](docs/SECURITY-MODEL.md) before relying on it, and report issues privately via [SECURITY.md](SECURITY.md).

## Privacy

Fingo collects nothing and sends nothing anywhere. See [PRIVACY.md](PRIVACY.md).

## Build from source

```bash
git clone <this repo> && cd Fingo
./scripts/release.sh          # tests + Mac app (zip, dmg) + Android APK + SHA256SUMS in dist/
```

Requirements and details: [docs/BUILDING.md](docs/BUILDING.md).

## Documentation

| | |
|---|---|
| [Install](docs/INSTALL.md) | macOS and Android installation |
| [Using Fingo](docs/USING.md) | pairing, unlocking, settings, unpairing |
| [Architecture](docs/ARCHITECTURE.md) | components and data flow |
| [Protocol](docs/protocol.md) | the Bluetooth wire format |
| [Security model](docs/SECURITY-MODEL.md) | what is protected, against whom, and what is not |
| [Accessibility & compliance notes](docs/ACCESSIBILITY.md) | VoiceOver / TalkBack, Reduce Motion, regulated environments |
| [Building](docs/BUILDING.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) | |
| [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Code of conduct](CODE_OF_CONDUCT.md) | |

## Disclaimer

Fingo is an independent project. It is not affiliated with, endorsed by, or sponsored by Apple Inc. or Google LLC. Apple, Mac, MacBook, macOS, Touch ID, Finder and Liquid Glass are trademarks of Apple Inc.; Android is a trademark of Google LLC. Fingo does not include or redistribute any Apple artwork: the picture of your Mac is read from your own Mac at runtime and sent only to your own paired phone. Check that the name "Fingo" is free to use in your region before publishing a fork.

## License

[MIT](LICENSE)

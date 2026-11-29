# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - first public release

### Added
- Pair an Android phone with a Mac over Bluetooth Low Energy; the pairing code is never transmitted (ECDH + HMAC mutual proof).
- Fingerprint unlock: single-use 20-second challenge signed by a hardware-backed, fingerprint-gated, attested ECDSA P-256 key; proximity check; lock-screen guard; optional Touch ID on the Mac.
- macOS menu-bar app with Liquid Glass design, first-run guide, Settings, VoiceOver and Reduce Motion support. Universal binary (Apple Silicon + Intel), macOS 15+.
- Android app (Android 9+) with Material 3 design, light/dark, TalkBack support, launcher icon and accent that follow the Mac's colour, and a picture of *your* Mac.
- Mac model/finish detection and a one-time, verified picture transfer to the phone.
- Tamper-evident audit log, revocation list, rate limits and lockouts.
- Plain-language status and error messages on both sides.

### Security
- AES-256-GCM encryption of all post-pairing Bluetooth traffic (challenge, signature, status, picture) with a per-pairing key; cleartext is refused on both sides. Phones paired before this must pair again.
- No third-party dependencies in the Mac app; no network permission on Android.
- Known limitations are documented in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

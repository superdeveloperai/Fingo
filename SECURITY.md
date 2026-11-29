# Security policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Use GitHub's private reporting: **Security tab → "Report a vulnerability"**. Include what you found, how to reproduce it, and the impact you believe it has. You will get an acknowledgement within a few days and we will work with you on a fix and coordinated disclosure.

## Scope

In scope: the Mac app and CLI (`macos/`), the Android app (`android/`), the pairing and unlock protocol (`docs/protocol.md`), and the build and release scripts.

Out of scope: attacks that require an already-compromised macOS account with Accessibility rights, a rooted/compromised phone, physical coercion, or someone who has both your unlocked phone and your finger. See [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) for what the design does and does not defend against.

## Supported versions

Only the latest release receives security fixes.

## Verifying downloads

Every release ships `SHA256SUMS.txt`. Check it before installing:

```bash
shasum -a 256 -c SHA256SUMS.txt
```

The Android APK is signed with the maintainers' release key; the Mac app is signed ad-hoc (see [docs/INSTALL.md](docs/INSTALL.md)).

## Hardening you can do

- Keep FileVault on and require your password after sleep/screen saver.
- Leave "Only when my phone is close" at *Nearby* or tighter.
- Turn on *Ask for Touch ID on this Mac first* if you want a second factor on the Mac.
- Unpair a lost phone from the Mac (menu bar → Unpair) immediately.

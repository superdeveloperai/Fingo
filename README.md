# Fingo

<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-macOS%2015%2B%20%7C%20Android%209%2B-6366f1.svg)](#requirements)
[![Release](https://img.shields.io/badge/Release-v1.0.0-10b981.svg)](https://github.com/superdeveloperai/Fingo/releases/tag/v1.0.0)
[![Website](https://img.shields.io/badge/Website-Live%20Demo-06b6d4.svg)](https://superdeveloperai.github.io/Fingo/)

**Unlock your Mac with your Android phone's fingerprint sensor over Bluetooth Low Energy.**

Touch your phone's fingerprint sensor to sign into macOS — instant, local, and zero cloud.

<br>

<img src="docs/images/demo.gif" alt="Fingo demo animation: Mac menu bar and Android phone syncing and unlocking" width="620" style="border-radius: 12px; box-shadow: 0 10px 30px rgba(0,0,0,0.4);">

<br><br>

[**Download for macOS (.dmg)**](https://github.com/superdeveloperai/Fingo/releases/latest) &nbsp;&bull;&nbsp;
[**Download for Android (.apk)**](https://github.com/superdeveloperai/Fingo/releases/latest) &nbsp;&bull;&nbsp;
[**Website & Live Demo**](https://superdeveloperai.github.io/Fingo/) &nbsp;&bull;&nbsp;
[**Documentation**](docs/ARCHITECTURE.md)

</div>

---

## Highlights

- **Hardware-Backed Biometrics:** Every unlock request demands a fresh fingerprint prompt via Android `BiometricPrompt`. The ECDSA P-256 signing key resides in Android Keystore's StrongBox / TEE and cannot be exported.
- **End-to-End Encrypted (AES-256-GCM):** All post-pairing Bluetooth Low Energy frames (challenges, responses, status, and artwork) are symmetrically encrypted with a per-pairing key. Cleartext post-pairing packets are rejected.
- **Strictly Offline & Local:** Operates entirely peer-to-peer over BLE GATT. Zero internet connection, zero cloud infrastructure, zero telemetry, and no account creation required.
- **Password Stays in macOS Keychain:** Your Mac login password never leaves your Mac's Keychain. Automated password submission occurs only while the display is confirmed to be actively locked and Accessibility privileges are granted.
- **Configurable Proximity Gate:** Built-in RSSI signal thresholds (*Immediate*, *Nearby*, *Room*) prevent unintentional unlocks from afar.
- **Native Platform Experience:** Built with SwiftUI utilizing macOS Liquid Glass surfaces on macOS 15+ and Jetpack Compose on Android 9+. Automatically detects your Mac model/finish and renders matching artwork on your phone.

---

## Screenshots

| macOS Menu Bar | macOS Settings | First-Run Setup |
|:---:|:---:|:---:|
| <img src="docs/images/mac-popover.png" width="240" alt="macOS Menu Bar Popover"> | <img src="docs/images/mac-settings.png" width="240" alt="macOS Settings Panel"> | <img src="docs/images/mac-setup-welcome.png" width="240" alt="macOS First Run Welcome"> |

| Android Sensor Ready | Android Preferences | Pairing Screen |
|:---:|:---:|:---:|
| <img src="docs/images/android-ready-dark.png" width="200" alt="Android Sensor Ready"> | <img src="docs/images/android-settings-dark.png" width="200" alt="Android Settings"> | <img src="docs/images/android-setup-dark.png" width="200" alt="Android Pairing"> |

---

## How It Works

```
┌───────────────────────────┐                  BLE GATT (AES-256-GCM)         ┌──────────────────────────────┐
│       Android Client      │ ◄─────────────────────────────────────────────► │         macOS Agent          │
│                           │                                                 │                              │
│ • Android Keystore (TEE)  │  1. Initiate Connection                         │ • CoreBluetooth Peripheral   │
│ • ECDSA P-256 Keypair     │ ◄── 2. Encrypted Challenge (32-byte Nonce) ───  │ • Generates single-use Nonce │
│ • BiometricPrompt Sensor  │                                                 │ • Checks RSSI Proximity Gate │
│   (CryptoObject Sign)     │  3. Fingerprint Authenticates & Signs Payload   │ • Verifies ECDSA Signature   │
│                           │ ── 4. Encrypted Signature Response ───────────► │ • Validates Lock State       │
└───────────────────────────┘                                                 │ • Types Password via CGEvent │
                                                                              └──────────────────────────────┘
```

1. **One-Time Pairing (ECDH + HMAC):** The Mac presents a single-use 6-digit code. Both devices execute an elliptic-curve Diffie-Hellman handshake with mutual HMAC proofs without transmitting the pairing code over the air. A hardware-backed key is generated and an AES-256-GCM session key is derived.
2. **Encrypted Challenge:** When unlocking, the Android app connects over BLE. The Mac responds with an encrypted 32-byte single-use nonce with a 20-second TTL.
3. **Biometric Signature:** Android displays a native `BiometricPrompt`. Upon fingerprint confirmation, the hardware key signs `MACBIOUNLOCK-V1|<nonce>|<macId>|<timestamp>`, which is encrypted and returned to the Mac.
4. **Verification & Unlock:** The Mac verifies the ECDSA signature, confirms Bluetooth RSSI proximity, verifies that the screen is locked, retrieves the user password from Keychain, and signs into the session.

---

## Installation & Setup

### Requirements
- **macOS:** macOS 15.0 or newer (Apple Silicon M1-M4 & Intel universal binary).
- **Android:** Android 9.0 (API 28) or newer with an enrolled biometric fingerprint sensor and Bluetooth LE.

### Quick Install

| Platform | Download | Verification |
|:---|:---|:---|
| **macOS** | [`Fingo-1.0.0-macOS.dmg`](https://github.com/superdeveloperai/Fingo/releases/latest) | `shasum -a 256 Fingo-1.0.0-macOS.dmg` |
| **Android** | [`Fingo-1.0.0-android.apk`](https://github.com/superdeveloperai/Fingo/releases/latest) | `shasum -a 256 Fingo-1.0.0-android.apk` |

> **Note for macOS:** The prebuilt disk image is ad-hoc signed for open-source distribution. If macOS Gatekeeper presents a prompt on initial launch, open **System Settings &rarr; Privacy & Security** and select **Open Anyway**, or execute:
> ```bash
> xattr -cr /Applications/Fingo.app
> ```

---

## Security Model

Fingo is engineered around cryptographic defense-in-depth:
- **Biometric Invalidation:** Android keys are registered with `setInvalidatedByBiometricEnrollment(true)`. Enrolling new fingerprints on the phone permanently invalidates the unlock key.
- **Replay Protection:** Nonces are cryptographically random (`SecRandomCopyBytes`), strictly single-use, and expire after 20 seconds.
- **Screen Lock Guard:** Keystroke injection via Quartz event taps is aborted if the display is not verified to be actively locked.
- **Cold Boot & FileVault:** Operates as a user-space agent post-login. Initial cold-boot password entry is required by macOS design for FileVault decryption.
- **Audit Logging:** All pairing events, challenge issuances, and unlock attempts are recorded in a local SHA-256 hash-chained log at `~/Library/Logs/MacBioUnlock/`.

For complete architectural details, see the [Security Model](docs/SECURITY-MODEL.md) and [Bluetooth Protocol Specification](docs/protocol.md).

---

## Building from Source

```bash
git clone https://github.com/superdeveloperai/Fingo.git
cd Fingo
./scripts/release.sh
```

Compiled deliverables and checksums will be generated in `dist/`. See [Building Guide](docs/BUILDING.md) for toolchain prerequisites.

---

## Documentation

- [Architecture & Data Flow](docs/ARCHITECTURE.md)
- [Cryptographic Protocol Specification](docs/protocol.md)
- [Security Model & Threat Assessment](docs/SECURITY-MODEL.md)
- [Installation Guide](docs/INSTALL.md)
- [Usage & Settings](docs/USING.md)
- [Accessibility & Compliance](docs/ACCESSIBILITY.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)

---

## License & Attribution

Distributed under the [MIT License](LICENSE). Copyright &copy; 2026 superdeveloperai.

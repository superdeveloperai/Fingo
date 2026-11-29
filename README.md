# Fingo

<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-macOS%2015%2B%20%7C%20Android%209%2B-6366f1.svg)](#system-requirements)
[![Release](https://img.shields.io/badge/Release-v1.0.0-10b981.svg)](https://github.com/superdeveloperai/Fingo/releases/tag/v1.0.0)
[![Website](https://img.shields.io/badge/Website-Live%20Site-06b6d4.svg)](https://superdeveloperai.github.io/Fingo/)
[![Support](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Donate-yellow.svg)](https://buymeacoffee.com/wasimahamad)

**Unlock your macOS computer with your Android fingerprint over Bluetooth Low Energy.**

Touch the fingerprint sensor on your phone to unlock your Mac. The system functions locally without cloud services or external servers.

<br>

<img src="docs/images/demo.gif" alt="Fingo demonstration showing macOS menu bar app and Android phone interface" width="620">

<br><br>

[**Download for macOS (.dmg)**](https://github.com/superdeveloperai/Fingo/releases/latest) &nbsp;&bull;&nbsp;
[**Download for Android (.apk)**](https://github.com/superdeveloperai/Fingo/releases/latest) &nbsp;&bull;&nbsp;
[**Live Website**](https://superdeveloperai.github.io/Fingo/) &nbsp;&bull;&nbsp;
[**Documentation**](docs/ARCHITECTURE.md) &nbsp;&bull;&nbsp;
[**Support Project**](https://buymeacoffee.com/wasimahamad)

</div>

___

## Key Capabilities

- **Hardware Biometric Security:** Each unlock requires live fingerprint authentication through the Android `BiometricPrompt` API. The ECDSA P-256 private key stays inside the Android Keystore hardware module (TEE or StrongBox) and cannot be exported.
- **End-to-End Encryption:** The system encrypts all Bluetooth Low Energy communications after pairing using AES-256-GCM. Both devices reject unencrypted packets.
- **Local Operation:** The software operates only over direct Bluetooth Low Energy connections. It requires no network connection, no external servers, and no user accounts.
- **Protected Keychain Storage:** Your Mac login password stays in the macOS Keychain. The application inputs the password through Quartz events only when the screen is locked.
- **Proximity Control:** Configurable signal strength thresholds (Immediate, Nearby, Room) block unlock requests from distant devices.
- **Native User Interface:** The macOS application uses SwiftUI and Liquid Glass surfaces. The Android client uses Jetpack Compose and Material 3 design.

___

## User Interface

| macOS Status Menu | macOS Settings | Initial Setup |
|:---:|:---:|:---:|
| <img src="docs/images/mac-popover.png" width="240" alt="macOS Status Item Popover"> | <img src="docs/images/mac-settings.png" width="240" alt="macOS Settings View"> | <img src="docs/images/mac-setup-welcome.png" width="240" alt="macOS Setup Window"> |

| Android Ready State | Android Preferences | Device Pairing |
|:---:|:---:|:---:|
| <img src="docs/images/android-ready-dark.png" width="200" alt="Android Sensor Ready State"> | <img src="docs/images/android-settings-dark.png" width="200" alt="Android Preferences Screen"> | <img src="docs/images/android-setup-dark.png" width="200" alt="Android Pairing Interface"> |

___

## System Operation

```
+---------------------------+       BLE GATT (AES-256-GCM Encrypted)        +------------------------------+
|      Android Client       | <===========================================> |         macOS Agent          |
|                           |                                               |                              |
| * Android Keystore (TEE)  |  1. Connect to Mac Peripheral                 | * CoreBluetooth Peripheral   |
| * ECDSA P-256 Keypair     | <--- 2. Send 32-Byte Encrypted Nonce -------- | * Generates Single-Use Nonce |
| * BiometricPrompt API     |                                               | * Verifies Signal RSSI Gate  |
|   (Signs Challenge)       |  3. User Confirms Biometric Authentication    | * Validates ECDSA Signature  |
|                           | ---- 4. Return Encrypted Signature Response-> | * Confirms Locked State      |
+---------------------------+                                               | * Enters Password (CGEvent)  |
                                                                            +------------------------------+
```

1. **Pairing Sequence:** The Mac displays a six-digit code. Both devices execute an Elliptic-Curve Diffie-Hellman (ECDH) exchange and verify mutual HMAC proofs. The pairing code is not sent across the air. Both devices derive a shared AES-256-GCM session key.
2. **Challenge Request:** When you start the unlock flow on Android, the phone connects via Bluetooth. The Mac creates a single-use 32-byte cryptographic nonce that expires after 20 seconds.
3. **Biometric Authorization:** The Android phone displays the system fingerprint prompt. When verified, the hardware key signs the payload `MACBIOUNLOCK-V1|<nonce>|<macId>|<timestamp>`. The client encrypts this response and transmits it to the Mac.
4. **Signature Verification and Unlock:** The Mac decrypts the message, verifies the ECDSA signature against the pinned public key, checks the signal proximity, confirms the display is locked, reads the password from the Keychain, and signs in.

___

## System Requirements

- **macOS:** macOS 15.0 or newer. Universal binary supports Apple Silicon (M1 through M4) and Intel processors.
- **Android:** Android 9.0 (API level 28) or newer with an enrolled fingerprint sensor and Bluetooth Low Energy support.

___

## Installation

### Binary Packages

| Platform | Package File | Integrity Check |
|:---|:---|:---|
| **macOS** | [`Fingo-1.0.0-macOS.dmg`](https://github.com/superdeveloperai/Fingo/releases/latest) | `shasum -a 256 Fingo-1.0.0-macOS.dmg` |
| **Android** | [`Fingo-1.0.0-android.apk`](https://github.com/superdeveloperai/Fingo/releases/latest) | `shasum -a 256 Fingo-1.0.0-android.apk` |

### macOS Security Gate Notice
The prebuilt macOS application is ad-hoc signed for independent distribution. If macOS displays a verification prompt on initial launch, open **System Settings > Privacy & Security** and select **Open Anyway**, or run this command in Terminal:

```bash
xattr -cr /Applications/Fingo.app
```

___

## Security Specifications

- **Key Invalidation on New Fingerprints:** Android hardware keys use `setInvalidatedByBiometricEnrollment(true)`. If a user registers a new fingerprint on the phone, the system invalidates the key immediately.
- **Replay Protection:** Nonces use secure random bytes (`SecRandomCopyBytes`). They are valid for one attempt only and expire after 20 seconds.
- **Display Lock Protection:** The macOS agent checks `CGSSessionScreenIsLocked`. Keystroke simulation does not run if the screen is already unlocked.
- **Audit Log Trail:** The Mac agent writes an immutable SHA-256 hash-chained log to `~/Library/Logs/MacBioUnlock/`.
- **Pre-Boot Limits:** The software runs as a user session agent. Cold boot and FileVault decryption require manual password entry by operating system design.

For full architectural documentation, read the [Security Model Specification](docs/SECURITY-MODEL.md) and [Bluetooth Protocol Specification](docs/protocol.md).

___

## Build from Source

```bash
git clone https://github.com/superdeveloperai/Fingo.git
cd Fingo
./scripts/release.sh
```

Build scripts generate verified artifacts in the `dist/` directory. Refer to [Build Documentation](docs/BUILDING.md) for required dependencies.

___

## Technical Documentation

- [Architecture Specification](docs/ARCHITECTURE.md)
- [Bluetooth Wire Protocol](docs/protocol.md)
- [Security Model and Threat Analysis](docs/SECURITY-MODEL.md)
- [Installation Guide](docs/INSTALL.md)
- [Operation and Configuration](docs/USING.md)
- [Accessibility Guide](docs/ACCESSIBILITY.md)
- [Troubleshooting Reference](docs/TROUBLESHOOTING.md)

___

## Developer and Creator

**Wasim Ahamad Samani**
Sole Owner, Architect, and Lead Developer.

- **LinkedIn:** [linkedin.com/in/wasim-ahamad-samani-584b25282](https://linkedin.com/in/wasim-ahamad-samani-584b25282)
- **GitHub:** [github.com/superdeveloperai](https://github.com/superdeveloperai)
- **Email:** [wahamad60@gmail.com](mailto:wahamad60@gmail.com)
- **Support:** If this project helps your workflow, [Buy Me a Coffee](https://buymeacoffee.com/wasimahamad).

___

## License

This project is licensed under the [MIT License](LICENSE). Copyright &copy; 2026 Wasim Ahamad Samani.

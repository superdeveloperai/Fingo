# Fingo Launch Package

This file contains the final submission texts for publishing Fingo across technical communities.

---

## 1. Hacker News (Show HN)

* **Submission Link:** https://news.ycombinator.com/submit
* **Title:** Show HN: Fingo – Unlock a Mac using an Android fingerprint over encrypted BLE
* **URL:** https://github.com/superdeveloperai/Fingo
* **Top-Level Comment (post immediately after submitting link):**

```text
I built Fingo, an open-source tool that lets you unlock macOS using your Android phone's fingerprint sensor over Bluetooth Low Energy.

Code and prebuilt packages: https://github.com/superdeveloperai/Fingo

How it works:
1. Pairing: The Mac displays a single-use 6-digit code. Both devices execute an ECDH key exchange with HMAC proofs without sending the code across the radio. This derives a shared AES-256-GCM session key and pins the public key.
2. Keys: Android creates a P-256 key in AndroidKeyStore requiring user biometric authentication (AUTH_BIOMETRIC_STRONG). It also sets setInvalidatedByBiometricEnrollment(true), so adding a new fingerprint to the phone invalidates the key.
3. Unlock: The phone connects over BLE. The Mac issues a 32-byte single-use nonce with a 20-second TTL. The phone prompts for a fingerprint to unlock the private key, signs the challenge payload, and returns the signature encrypted with AES-256-GCM.
4. Mac execution: The Mac verifies the signature, verifies an RSSI proximity threshold, checks that the screen is currently locked, and inputs the password via CGEvent.

Limits and known issues:
- Not notarized: The macOS binary is ad-hoc signed, requiring Gatekeeper confirmation on initial launch.
- No FileVault support: It runs as a user-level agent after login. It cannot decrypt FileVault on cold boot.
- No forward secrecy: The session key is established once at pairing and stored in macOS Keychain and AndroidKeyStore.
- Bluetooth stability: In physical testing, an unlock attempt encountered a BLE notification chunk-reassembly timeout before re-pairing. Multi-cycle reliability is still being tested.
- Not audited: This project has not undergone an independent cryptographic audit.

The repository includes documentation on the wire protocol and security model. Feedback on the cryptographic handshake and BLE state machine is welcome.
```

---

## 2. Reddit: r/macapps

* **Submission Link:** https://www.reddit.com/r/macapps/submit
* **Title:** [OS] Fingo: Unlock your Mac with your Android fingerprint over encrypted BLE
* **Body Text:**

```text
Problem:
Unlocking a Mac without typing a password usually requires an Apple Watch or built-in Touch ID, leaving Android phone users with manual password entry.

Comparison:
1. Apple Watch Unlock: Apple's native feature operates at the OS level via private APIs. It is more seamless and works without a third-party daemon. However, it requires Apple hardware and does not support Android devices.
2. BLEUnlock: An open-source tool that unlocks the Mac based on proximity (RSSI signal strength) of any Bluetooth device. It does not require an Android app. However, it triggers automatically by distance alone without requiring a biometric verification prompt on the device itself.
Where Fingo differs: Fingo requires an explicit biometric scan on the Android phone for every unlock request. The key is hardware-backed and invalidates if new fingerprints are enrolled on the phone.

Pricing and Distribution:
Free and open-source under the MIT license.
GitHub: https://github.com/superdeveloperai/Fingo
Releases: https://github.com/superdeveloperai/Fingo/releases/latest

Technical limits:
- The macOS build is ad-hoc signed, not notarized by Apple. You need to approve it under Privacy & Security on first run.
- It runs as a user-space menu bar agent, meaning it cannot unlock the Mac at cold boot before FileVault is decrypted.
- It has not been independently security-audited.
- Bluetooth notification chunk reassembly timed out on one real-device test cycle and multi-cycle reliability is still under evaluation.
```

---

## 3. Reddit: r/opensource (Weekly Showcase Thread)

* **Location:** Pinned "New Project Showcase" thread in https://www.reddit.com/r/opensource/
* **Comment Text:**

```text
Project: Fingo
Repository: https://github.com/superdeveloperai/Fingo
License: MIT

Description:
Fingo is an open-source tool to unlock a macOS session using an Android phone's fingerprint sensor over Bluetooth Low Energy.

Architecture:
- Cryptography: Out-of-band 6-digit pairing via ECDH and mutual HMAC verification. Post-pairing traffic (challenges, responses, status) is encrypted with AES-256-GCM.
- Biometrics: The Android private key is generated in AndroidKeyStore with user authentication required for every signature. The key is automatically destroyed if new fingerprints are added to the device.
- Mac Session: The Mac agent checks that the display is actively locked, confirms BLE RSSI proximity, and submits the password via CGEvent.

Current limits:
- Not Apple-notarized (ad-hoc signed).
- Cannot unlock at pre-boot (FileVault requires a physical password on cold start).
- The static per-pairing symmetric key lacks forward secrecy.
- Multi-cycle Bluetooth packet chunk reassembly reliability is still being tested after an earlier real-device timeout.
```

---

## 4. Reddit: r/androiddev (Monthly Showcase Thread)

* **Location:** Monthly Showcase thread in https://www.reddit.com/r/androiddev/
* **Comment Text:**

```text
App: Fingo (Android companion client)
Source: https://github.com/superdeveloperai/Fingo
Price: Free, open-source (MIT)

What it does:
Acts as a biometric authenticator to unlock a paired macOS machine over Bluetooth Low Energy.

Implementation details:
- Jetpack Compose with Material 3 UI.
- Generates an ECDSA P-256 keypair in AndroidKeyStore requiring AUTH_BIOMETRIC_STRONG.
- Uses BiometricPrompt.CryptoObject initialized with a Signature instance to sign a 32-byte nonce challenge issued by the Mac.
- Encrypts post-pairing BLE GATT frames using AES-256-GCM with keys stored in AndroidKeyStore.
- Handles BLE MTU negotiation and packet fragmentation down to 20-byte compatibility limits.

Known open issues:
- Needs more testing across varied Android Bluetooth stacks; one real-device test encountered a BLE notification chunk-reassembly timeout.
```

---

## 5. DEV Community (dev.to)

* **Submission Link:** https://dev.to/new
* **Title:** Building a local biometric bridge between Android and macOS over encrypted BLE
* **Tags:** `opensource`, `security`, `android`, `swift`
* **Markdown Body:**

```markdown
I built Fingo, an open-source system that lets an Android phone's fingerprint sensor unlock a macOS session. The project repository is at https://github.com/superdeveloperai/Fingo.

Here is an overview of how the cryptographic exchange and platform boundaries are handled.

### 1. Mutual Authentication and Pairing
The Mac displays a 6-digit code. The code is never transmitted across Bluetooth:
1. Both devices generate ephemeral P-256 keypairs and exchange public keys.
2. Both derive a shared secret using ECDH.
3. Both compute HMAC proofs using the 6-digit code as the key and verify that both sides know the secret.
4. A static AES-256-GCM channel key is derived and saved in macOS Keychain and AndroidKeyStore.

### 2. Biometric Key Binding on Android
The Android client creates an EC secp256r1 keypair:
- setUserAuthenticationRequired(true)
- setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
- setInvalidatedByBiometricEnrollment(true)

The private key cannot sign data without an authenticated BiometricPrompt session, and adding a new fingerprint invalidates the key.

### 3. Unlock Flow
1. Android connects over BLE GATT (Service UUID: 6E400001-B5A3-F393-E0A9-E50E24DCCA9E).
2. The Mac generates a 32-byte random nonce with a 20-second TTL.
3. The phone prompts for a fingerprint scan, signs the canonical payload (MACBIOUNLOCK-V1|nonce|macId|timestamp), encrypts the response with AES-256-GCM, and sends it.
4. The Mac verifies the signature, confirms that the screen is locked via CGSessionCopyCurrentDictionary, checks the RSSI threshold, and enters the password via CGEvent.

### 4. Technical Constraints and Limits
- Cold Boot: By design, user-space daemons cannot unlock FileVault on a cold restart.
- Notarization: The macOS application is ad-hoc signed for open-source distribution.
- Transport stability: A physical test run previously encountered a chunk-reassembly timeout during fragmented notification transfers. Multi-cycle testing is ongoing.
- Audit status: The implementation has not undergone third-party cryptographic review.
```

---

## 6. LinkedIn (Announcement Post)

* **Platform:** LinkedIn
* **Post Text:**

```text
I developed Fingo, an open-source biometric unlock utility connecting Android and macOS over Bluetooth Low Energy.

Repository and releases: https://github.com/superdeveloperai/Fingo
Technical documentation: https://superdeveloperai.github.io/Fingo/

Core technical implementation:
* Pairing executes an out-of-band ECDH exchange with mutual HMAC proofs without sending the 6-digit code across the radio.
* Android keys are generated in AndroidKeyStore requiring live biometric verification (AUTH_BIOMETRIC_STRONG) and invalidate automatically if new fingerprints are enrolled on the device.
* All post-pairing BLE communication is encrypted with AES-256-GCM.
* macOS login passwords remain stored in the local Keychain and are input via Quartz events only when the display is verified to be actively locked.

Current technical limits:
* Ad-hoc signed binary on macOS (requires initial Gatekeeper user confirmation).
* User-space execution prevents cold-boot FileVault decryption.
* Early real-device testing encountered a BLE notification chunk-reassembly timeout, so multi-cycle testing remains ongoing.

The complete code, protocol specification, and threat model documentation are available on GitHub.
```

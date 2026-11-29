# Security model

This is an honest description of what Fingo protects, against whom, and where it stops. It has **not** been independently audited. If you find a flaw, please report it privately (see [SECURITY.md](../SECURITY.md)).

## What is being protected

Your Mac's lock screen: only a phone you paired, with your fingerprint, nearby, should be able to make the Mac type your password. The password itself must never leave the Mac.

## How an unlock is secured

| Property | Mechanism |
|---|---|
| *Something you have* | A per-pairing **ECDSA P-256 key in the phone's Android Keystore** (hardware-backed where available), not exportable. |
| *Something you are* | The key is created with user authentication required and `BIOMETRIC_STRONG`; every signature needs a fresh fingerprint. It is **invalidated if fingerprints are added or changed**. |
| No replay | Each challenge is a random 32-byte nonce, valid for **20 seconds, once**. Reused, expired or tampered requests are rejected. |
| Bound to this Mac | The signed payload includes the Mac's identity. The phone refuses to sign for any Mac other than the one it paired with, and the Mac rejects signatures made for another Mac. |
| Proximity | The phone measures the Bluetooth signal strength to the Mac and the value is part of the signed payload; the Mac refuses if it is below your chosen limit. |
| Encrypted channel | After pairing, every message (challenge, signature, status, picture) is sealed with **AES-256-GCM** under a per-pairing key derived from the pairing exchange. Direction is bound into the authenticated data, so a reply can't be reflected back. The key is stored in the Mac Keychain and, on the phone, as a non-exportable Android Keystore key. The Mac refuses any cleartext message other than the two pairing messages; the phone refuses cleartext replies. |
| Brute force | Pairing and unlock attempts are rate limited and lock out after repeated failures; challenge issuance is capped. |
| Only when appropriate | The Mac types the password only if the screen really is locked, Accessibility is allowed and (optionally) Touch ID on the Mac is confirmed. It refuses and tells the phone why if any of these fail. |
| Revocation | Unpairing records the phone on a revoked list first, so it can never unlock again even if an old key item cannot be deleted. |
| Accountability | Every pair/unlock/refusal is written to a hash-chained local audit log containing no secrets. |

## Pairing

The 6-digit code is **never transmitted**. The Mac and phone run an ephemeral ECDH exchange and each proves it knows the code with an HMAC bound to the whole transcript (mutual proof). A passive listener learns nothing usable; an attacker who guesses wrong in the live window is locked out.

## Threats and what happens

| Threat | Outcome |
|---|---|
| Someone steals your **locked** phone | Cannot sign without a fingerprint. |
| Someone adds their own fingerprint to your phone | The signing key is invalidated; unlock stops working until you re-pair. |
| Bluetooth sniffing / replaying captured traffic | Traffic is encrypted; even decrypted, challenges are single-use and expire in 20 s, so nothing captured lets an attacker sign. |
| A fake "Fingo Mac" tries to trick your phone | The phone pins your Mac's identity and verifies a pairing proof; it will not sign for other Macs. |
| Someone far away tries to unlock your Mac | Needs a signature that requires your fingerprint; the proximity check adds a second hurdle. |
| Lost phone | Unpair it on the Mac immediately (menu bar → Unpair). |
| Malware running as you on the Mac | **Out of scope.** Anything with Accessibility rights can already type for you. |

## Known limitations (read these)

1. **What the encryption does not hide.** The Bluetooth advertisement (service UUID, device name), the pairing public values, and a short *key identifier* sent with every message stay visible. The key identifier is stable, so someone nearby can tell it is the same phone talking to the same Mac over time (linkability), though not what is said. The channel key is static per pairing, so there is **no forward secrecy**: if a pairing key were ever extracted from a device, recorded past traffic could be decrypted. Unpair to destroy it. *Planned:* a per-connection ephemeral key exchange.
2. **The 6-digit pairing code has limited entropy.** Someone who only *listens* to a pairing cannot guess it offline (they lack both ephemeral private keys). The real risk is an **active man-in-the-middle during the 3-minute pairing window**: they could relay and then guess the code offline against the proof the phone sends. Online guessing against the Mac is rate-limited. Pair in a place you trust. *Planned:* a longer code or short-authentication-string comparison.
3. **Relay attacks.** The proximity value is measured by the phone and signed, so it proves the phone's key signed it, not that the phone is physically near. An attacker relaying Bluetooth between a far-away phone and the Mac would still need you to touch the sensor for that specific request.
4. **Key attestation is collected but not independently verified by the Mac yet.** The Mac records whether the phone reported a hardware-backed key; a modified phone app could misreport it (it still could not sign without the private key it generated).
5. **The audit log is tamper-evident, not tamper-proof.** Edits and deletions in the middle are detected; someone with full access to your user account could remove the whole file.
6. **Your Mac password is stored on the Mac** (Keychain, this-device-only, never logged or transmitted). Anyone who can unlock your Keychain can read it. Enabling unlock is a convenience/security trade-off; the default is *off*.
7. **Ad-hoc signed, not notarized.** Verify downloads with `SHA256SUMS.txt`. A notarized Developer ID build is on the roadmap.
8. **Not audited.** No third party has reviewed the cryptography or code.

## Supply chain

- Mac app: **zero third-party dependencies** (Apple frameworks only).
- Android app: AndroidX, Jetpack Compose and Material 3 only.
- Every release lists SHA-256 checksums; the Android APK is signed with a stable release key.

## Roadmap

Per-connection ephemeral keys (forward secrecy) · short-authentication-string pairing · Mac-side verification of key attestation · Developer ID signing + notarization · reproducible builds · external security review.

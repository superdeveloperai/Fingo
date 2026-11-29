# Architecture

```mermaid
flowchart LR
  subgraph Phone["Android phone"]
    UI[Compose UI] --> BLE[BleUnlockClient<br/>GATT central]
    UI --> BIO[BiometricPrompt]
    BIO --> KS[(Android Keystore<br/>ECDSA P-256, fingerprint-gated)]
  end
  subgraph Mac["Mac"]
    PERI[BLEPeripheralService<br/>CBPeripheralManager] --> VER[PasskeyVerifier]
    VER --> KC[(Keychain<br/>paired public keys, password)]
    VER --> UNL[ScreenUnlocker<br/>lock check + CGEvent typing]
    VER --> AUD[(Hash-chained audit log)]
    APP[SwiftUI menu-bar app] --> VER
  end
  BLE <-- "BLE GATT: JSON frames in 20-byte chunks" --> PERI
```

## Components

| Path | What it is |
|---|---|
| `macos/Sources/MacBioAgentCore` | Verifier, pairing crypto, Keychain, screen unlocker, BLE peripheral, audit logger, Mac-model detection. No third-party dependencies. |
| `macos/Sources/MacBioMenuBar` | The SwiftUI/AppKit menu-bar app (status item + popover, Settings, setup). |
| `macos/Sources/MacBioAgentCLI` | Small command-line tool (`status`, `audit`, …) for diagnostics. |
| `android/app` | The Android app (Kotlin, Jetpack Compose, Material 3). |
| `docs/protocol.md` | The wire format. |

## Flow in one paragraph

The Mac advertises a BLE GATT service. The phone connects, subscribes to the status characteristic and writes JSON requests to the other one. Replies are split into 20-byte notifications and reassembled by brace balancing. Pairing derives a shared key with ECDH, proves knowledge of the 6-digit code with HMACs in both directions, and stores the phone's hardware-backed public key on the Mac. An unlock is a single-use challenge signed by that key after a fingerprint; the Mac verifies it, checks proximity and that the screen is locked, then types the password with `CGEvent`.

## Encryption

At pairing both sides derive `K = HKDF(kPair, "fingo-channel-v1")` from the same ECDH+code secret that authenticates pairing. After that every frame is an envelope `{"v":3,"type":"ENC","kid","n","c"}` (AES-256-GCM, 96-bit random IV, authenticated data `fingo-v3|kid|p2m|m2p`). Only `PAIR_INIT`/`PAIR_CONFIRM` and refusals travel in the clear. The picture uses the `ENC_BIN` layout (header + raw ciphertext) to keep frames small.

## The picture of your Mac

After a successful pairing or unlock the Mac offers a ~25 KB PNG of itself (the system's own image for this computer with a generated wallpaper on its screen). The phone may request it once, within 45 seconds, and verifies size and a SHA-256 prefix before storing it. It is display-only and is never part of any security decision.

## Storage

| Where | What |
|---|---|
| macOS Keychain (`com.macbiounlock.agent`) | paired public keys + metadata, revoked-device list, login password (optional), integrity key |
| `~/Library/Logs/MacBioUnlock/` | text log and hash-chained audit log |
| Android Keystore | the signing key (non-exportable) |
| Android app storage | paired Mac record and picture; backups disabled |

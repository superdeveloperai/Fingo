# Fingo BLE protocol (v2)

Fingo is one Mac app and one Android app that speak this BLE contract (`"v": 2`). The phone pairs with the Mac once, then proves it is you with a fingerprint-gated signature for every unlock.

## 1. BLE GATT Service & Characteristics

- **Service UUID:** `6E400001-B5A3-F393-E0A9-E50E24DCCA9E` (Advertised by Mac `CBPeripheralManager`)
- **Characteristics:**
  - `6E400002-B5A3-F393-E0A9-E50E24DCCA9E` (**Challenge / Status**, `Read` + `Notify`):
    - Mac sends JSON frames chunked to `max(20, central.maximumUpdateValueLength)` bytes; Android reassembles via brace-balanced framing (cap 16 KB, max depth 16, 5s partial-frame timeout).
  - `6E400003-B5A3-F393-E0A9-E50E24DCCA9E` (**Response / Pair**, `Write` + `WriteWithoutResponse`):
    - Android writes pairing handshake requests or signed unlock responses (`<= 4096` bytes).

## 2. Cryptographic Primitives & Proximity Threat Model

- **Curve:** NIST P-256 (`secp256r1` / `P256` in Apple `CryptoKit`, `EC` `secp256r1` in `AndroidKeyStore`).
- **Signing Algorithm:** `SHA256withECDSA` (ASN.1 DER-encoded ECDSA signature).
  - Android: `Signature.getInstance("SHA256withECDSA")` backed by `BiometricPrompt.CryptoObject` (`AndroidKeyStore`, StrongBox-with-TEE fallback, `setInvalidatedByBiometricEnrollment(true)`, X.509 Key Attestation verification).
  - macOS `CryptoKit`: `P256.Signing.ECDSASignature(derRepresentation: signatureBytes)`.
- **Public Key Wire Format:** Uncompressed ANSI X9.63 point (`65 bytes`: `0x04 || X(32) || Y(32)`), Base64-encoded in JSON frames.
- **Pairing Key Agreement & Derivation (v2):**
  - Ephemeral P-256 ECDH (`sharedSecret` = 32-byte X coordinate).
  - `codeStretch = PBKDF2-HMAC-SHA256(UTF8(code), "MACBIO-PAIR-PBKDF2|" || pairSessionId, 20000, 32)`
  - `kPair = HKDF-SHA256(ikm = sharedSecret || codeStretch, salt = clientEphX963 || macEphX963, info = "MACBIOUNLOCK-PAIR-V2", 32)`
  - Mutual `HMAC-SHA256` proofs bind `macId`, `pairSessionIdB64`, `deviceId`, both ephemeral public keys, and `publicKeyX963B64`. **The 6-digit pairing code is NEVER transmitted over BLE.**
- **RSSI Proximity Measurement & Spoofing Boundary:**
  - macOS `CBPeripheralManager` cannot read a connected `CBCentral`'s RSSI natively.
  - Therefore, the Android phone measures the Mac's BLE RSSI via `BluetoothGatt.readRemoteRssi()` (with `ScanResult.rssi` fallback if the stack fails/times out) **before** prompting biometrics, enforces the local threshold, and **binds the measured `rssi` directly inside the ECDSA-signed payload** (`MACBIOUNLOCK-V2|...|rssi`).
  - **Security property:** Because `rssi` is signed by the hardware-backed `AndroidKeyStore` key, a passive sniffer or active BLE MITM/relay attacker cannot rewrite or inflate `rssi` in transit. Only the legitimate key holder itself (compromised phone OS/app) could spoof its own reported RSSI. Mac enforces `rssi >= rssiThreshold` (default `-70 dBm`, `requireRSSI = true` in agent/daemon).

## 3. Message Framing (UTF-8 JSON over GATT, `"v": 2`)

Every message includes `"v": 2`. Explicit protocol versions other than `2` are rejected with `errorCode: "E_UNSUPPORTED_VERSION"`.

### A. Pairing v2 Flow (Zero Plaintext Code Transmission)
1. **Android -> Mac (`PAIR_INIT`)**:
   ```json
   {
     "v": 2,
     "type": "PAIR_INIT",
     "deviceId": "android-uuid",
     "deviceName": "SM-N950F",
     "clientEphemeralX963B64": "<base64 65-byte ephemeral pubkey>"
   }
   ```
2. **Mac -> Android (`PAIR_CHALLENGE`)** *(zero code-derived data returned to prevent offline code oracles)*:
   ```json
   {
     "v": 2,
     "type": "PAIR_CHALLENGE",
     "macId": "<mac-uuid>",
     "pairSessionIdB64": "<base64 16-byte random session id>",
     "macEphemeralX963B64": "<base64 65-byte ephemeral pubkey>"
   }
   ```
   *(Or `PAIR_ACK` with `"status": "DENIED"` and `errorCode` if pairing mode is inactive/expired/locked out.)*
3. **Android -> Mac (`PAIR_CONFIRM`)**:
   ```json
   {
     "v": 2,
     "type": "PAIR_CONFIRM",
     "pairSessionIdB64": "<base64 16-byte session id>",
     "deviceId": "android-uuid",
     "deviceName": "SM-N950F",
     "publicKeyX963B64": "<base64 65-byte AndroidKeyStore identity key>",
     "clientProofB64": "<base64 HMAC-SHA256(kPair, 'CLIENT-CONFIRM|...')>",
     "keyAttestationSummary": "HARDWARE_TEE|ATTESTED=true|INVALIDATE_ON_ENROLL=true"
   }
   ```
4. **Mac -> Android (`PAIR_ACK`)**:
   ```json
   {
     "v": 2,
     "type": "PAIR_ACK",
     "status": "PAIRED",
     "macId": "<mac-uuid>",
     "macProofB64": "<base64 HMAC-SHA256(kPair, 'MAC-CONFIRM|...')>",
     "reason": "ok",
     "errorCode": "E_OK"
   }
   ```
   - Android verifies `macProofB64` before pinning `macId`.
   - Legacy plaintext `PAIR_REQ` is hard-rejected with `errorCode: "E_LEGACY_PAIRING_DISABLED"`, `reason: "legacy_plaintext_pairing_disabled"`.
   - After 5 failed pairing confirmation attempts, the session is invalidated and locked out with exponential backoff (`E_PAIRING_LOCKED`).

### B. Unlock Challenge-Response Flow
1. **Android -> Mac (`CHALLENGE_REQ`) -> Mac -> Android (`CHALLENGE`)**:
   ```json
   {
     "v": 2,
     "type": "CHALLENGE",
     "nonceB64": "<base64 32-byte random nonce>",
     "macId": "<mac-uuid>",
     "timestamp": 1732885000
   }
   ```
   - Nonce is generated via `SecRandomCopyBytes` (32 bytes), valid for **20 seconds** (measured using monotonic uptime to avoid false rejection on small NTP adjustments, plus wall-clock skew bounds), **single-use**, rate-limited (20/60s window).
   - **Android pre-biometric validation:** verifies `pinnedMacId` matches `challenge.macId`, verifies 32-byte nonce, verifies clock skew `<= 30s`, measures `BluetoothGatt.readRemoteRssi()`, and checks local RSSI threshold BEFORE displaying `BiometricPrompt`.
2. **Signed Payload (Exact UTF-8 bytes signed by Android Keystore):**
   ```
   MACBIOUNLOCK-V2|<nonceB64>|<macId>|<timestamp>|<rssiOrNone>
   ```
   where `<rssiOrNone>` is the integer string (e.g. `"-54"`) or `"none"` if `rssi` is `null`.
3. **Android -> Mac (`AUTH_RESP`)**:
   ```json
   {
     "v": 2,
     "type": "AUTH_RESP",
     "deviceId": "android-uuid",
     "nonceB64": "<base64 32-byte nonce>",
     "timestamp": 1732885000,
     "signatureDerB64": "<base64 DER ECDSA signature>",
     "rssi": -54
   }
   ```
4. **Mac Verification & Response (`AUTH_STATUS`)**:
   ```json
   {
     "v": 2,
     "type": "AUTH_STATUS",
     "status": "UNLOCKED",
     "reason": "ok",
     "errorCode": "E_OK"
   }
   ```
   Mac checks protocol version, rate limit/lockout, RSSI proximity gate (`rssi >= threshold`, `requireRSSI`), single-use nonce consumption, monotonic age `<= 20s` & clock skew, revocation tombstones (`E_DEVICE_REVOKED`), pinned public key HMAC integrity (`E_KEY_INTEGRITY_FAILED`), and `SHA256withECDSA` signature over `MACBIOUNLOCK-V2|<nonceB64>|<macId>|<timestamp>|<rssiOrNone>`.
   Every attempt is recorded to the rotating hash-chained audit log (`~/Library/Logs/MacBioUnlock/audit.log`, `chmod 600`, zero secrets).

### C. Canonical Error Codes (`errorCode`)
| Code | Meaning |
|---|---|
| `E_OK` | Success |
| `E_PAIRING_INACTIVE` | Pairing mode is not active |
| `E_PAIRING_EXPIRED` | Pairing window TTL expired |
| `E_PAIRING_LOCKED` | Pairing locked out after 5 failed attempts |
| `E_PAIRING_PROOF_INVALID` | Client HMAC proof verification failed |
| `E_LEGACY_PAIRING_DISABLED` | Plaintext `PAIR_REQ` rejected |
| `E_RATE_LIMITED` | Per-device or sliding-window backoff active |
| `E_AUTH_LOCKED` | Device locked out after repeated failed unlock attempts |
| `E_RSSI_REQUIRED` | Proximity RSSI missing when `requireRSSI=true` |
| `E_RSSI_TOO_LOW` | Measured RSSI below configured threshold |
| `E_NONCE_INVALID_OR_USED` | Unknown, expired, or already-consumed nonce |
| `E_CHALLENGE_EXPIRED` | Challenge exceeded 20s TTL |
| `E_CLOCK_SKEW` | Clock skew outside allowed window |
| `E_DEVICE_UNPAIRED` | Device has no pinned key on this Mac |
| `E_DEVICE_REVOKED` | Device was explicitly revoked on this Mac (triggers client pin cleanup) |
| `E_KEY_INTEGRITY_FAILED` | Keychain HMAC integrity verification failed |
| `E_SIGNATURE_INVALID` | ECDSA signature invalid or payload tampered (including tampered `rssi`) |
| `E_UNSUPPORTED_VERSION` | Unsupported protocol `"v"` field |
| `E_PAYLOAD_TOO_LARGE` | Incoming frame exceeded 4096 bytes |
| `E_MALFORMED_MESSAGE` | Invalid UTF-8, JSON depth `> 16`, or missing fields |
| `E_INTERNAL_ERROR` | Keychain, RNG, or internal crypto failure |


---

## 4. Additions in Fingo 1.0 (display-only, never part of a security decision)

### Chunked notifications
Replies from the Mac are sent as GATT notifications of at most the negotiated update length (20 bytes on a default MTU). The phone reassembles a JSON object by balancing braces (string- and escape-aware), with size, nesting-depth and timeout limits.

### Reason codes on `AUTH_STATUS`
When the signature is valid but the Mac itself cannot act, it answers `DENIED` with `errorCode: "E_UNLOCK_ACTION_FAILED"` and one of these `reason` values so the phone can explain it:

| reason | meaning |
|---|---|
| `mac_already_unlocked` | The screen was not locked; nothing was typed. |
| `accessibility_missing` | macOS Accessibility is not allowed for Fingo. |
| `password_not_set` | Unlock is on but no password is stored. |
| `touch_id_required` | The optional Touch ID check on the Mac was not confirmed. |
| `secure_input_active` / `keyboard_event_failed` | The Mac could not type right now. |

Other refusals use the existing codes in section 3.C.

### `mac` object (optional)
A successful `PAIR_ACK` (`status: "PAIRED"`) and a successful `AUTH_STATUS` (`status: "UNLOCKED"`) may carry:

```json
"mac": { "family": "macbook-pro", "name": "MacBook Pro", "color": "space-black",
         "colorHex": "#2E2E30", "chip": "Apple M3 Pro", "iconId": "21c150fd772bf1d4" }
```
It is cosmetic. It is not covered by any signature and is ignored for every access decision. Field lengths are capped on receipt.

### One-time picture of the Mac
If `iconId` is new to the phone, it may send, on the same connection and within **45 seconds** of that successful reply:

```json
{"v":2,"type":"ICON_REQ","iconId":"21c150fd772bf1d4"}
```
The Mac answers once (the window is consumed) with a JSON header immediately followed by the raw PNG bytes:

```
{"v":2,"type":"ICON_DATA","iconId":"21c150fd772bf1d4","size":24760}<PNG bytes>
```
The phone verifies `size` (max 64 KiB) and that the first 8 bytes of `SHA-256(png)` equal `iconId` before storing anything. Requests outside the window, repeated requests, or an unknown `iconId` get no reply.


---

## 5. Encrypted channel (v3 envelope)

After pairing, every message except `PAIR_INIT` and `PAIR_CONFIRM` is wrapped in an AES-256-GCM envelope.

- **Key:** `K = HKDF-SHA256(ikm = kPair, salt = 32 zero bytes, info = "fingo-channel-v1")`, 32 bytes. `kPair` is the pairing key of section 3.A. The Mac keeps `K` in the Keychain; the phone imports it into the Android Keystore as a non-exportable AES key.
- **Key id:** `kid = hex(SHA256(K)[0..8])` (16 hex chars). Not secret.
- **Envelope:** `{"v":3,"type":"ENC","kid":"…","n":"<b64 12-byte IV>","c":"<b64 ciphertext‖16-byte tag>"}`
- **Associated data:** `"fingo-v3|" + kid + "|" + dir`, with `dir` = `p2m` (phone→Mac) or `m2p` (Mac→phone). A frame sealed for one direction does not open in the other.
- **Plaintext:** the unchanged v2 JSON of sections 3–4.
- **Picture:** `{"v":3,"type":"ENC_BIN","kid","n","size":N}` followed by `N` raw bytes of ciphertext‖tag; the plaintext is the `ICON_DATA` header plus PNG of section 4.
- **Clear exceptions:** `PAIR_INIT`, `PAIR_CONFIRM`, `PAIR_CHALLENGE`, a *denied* `PAIR_ACK`, and refusals `DENIED` with `reason` `unknown_channel` / `encryption_required` (`errorCode: E_ENCRYPTION_REQUIRED`). A successful `PAIR_ACK` is encrypted. Both sides drop any other cleartext message; a frame that fails authentication gets no reply.
- **Revoked / unknown phones:** their key is deleted on the Mac, so they receive the clear `unknown_channel` refusal and the phone asks the user to pair again (it never auto-forgets on an unauthenticated message).
- **Test vector** (`K` = bytes `00..1f`, IV = bytes `00..0b`, dir `p2m`, plaintext `{"v":2,"type":"CHALLENGE_REQ"}`): `kid` = `630dcd2966c43366`, `c` = `PCCgOf/X7jn5OOfuk9NaLsuXy3i1NRg5ZzWg1D8UcVmSxMOkwN8c7b86d6w4Fw==`. Asserted by the Swift and Kotlin tests; computed independently with Python.

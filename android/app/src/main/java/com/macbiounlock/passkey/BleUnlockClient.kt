package com.macbiounlock.passkey

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.util.Log
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

enum class BleFlowState {
    IDLE,
    SCANNING,
    CONNECTING,
    CONNECTED,
    PAIRING,
    MEASURING_RSSI,
    AWAITING_BIOMETRIC,
    SENDING_AUTH,
    RETRYING,
    PAIRED,
    UNLOCKED,
    ERROR
}

@SuppressLint("MissingPermission")
class BleUnlockClient(
    private val context: Context,
    private val dispatchToMain: ((() -> Unit) -> Unit)? = null,
    private val scheduleDelayed: ((Long, Runnable) -> Unit)? = null,
    private val cancelScheduled: ((Runnable) -> Unit)? = null,
    /** Production always encrypts; unit tests that feed cleartext frames switch this off. */
    private val requireEncryption: Boolean = true,
    private val channelKeys: ChannelKeyLookup = AndroidChannelKeys(context)
) {
    companion object {
        private val SERVICE_UUID = UUID.fromString(ProtocolCodec.SERVICE_UUID)
        private val CHALLENGE_CHAR_UUID = UUID.fromString(ProtocolCodec.CHALLENGE_CHAR_UUID)
        private val RESPONSE_CHAR_UUID = UUID.fromString(ProtocolCodec.RESPONSE_CHAR_UUID)
        private val CCCD_UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        internal const val RX_PARTIAL_TIMEOUT_MS = 5000L
        internal const val RSSI_READ_TIMEOUT_MS = 1200L
        internal const val SCAN_TIMEOUT_MS = 20_000L
        internal const val OPERATION_TIMEOUT_MS = 12_000L
        internal const val MAX_TRANSIENT_RETRIES = 2
    }

    private enum class OperationKind { PAIR, UNLOCK }

    private data class ActivePairingHandshake(
        val deviceId: String,
        val deviceName: String?,
        var pairingCode: String,
        val ephKeyPair: KeyPair,
        val ephPubX963: ByteArray,
        val ephPubX963B64: String,
        val identityKeyProvider: (ByteArray, String) -> Pair<String, String?>,
        var derivedKey: ByteArray? = null,
        var pairSessionIdB64: String? = null,
        var macId: String? = null,
        var macEphX963B64: String? = null,
        var identityPubX963B64: String? = null,
        var channelKey: ByteArray? = null
    ) {
        fun scrub() {
            pairingCode = ""
            channelKey?.fill(0)
            channelKey = null
            derivedKey?.fill(0)
            derivedKey = null
        }
    }

    /** Encrypts an outgoing post-pairing message with the paired Mac's channel key (cleartext only when encryption is switched off). */
    private fun sealOut(plain: ByteArray): ByteArray? {
        if (!requireEncryption) return plain
        val mac = synchronized(stateLock) { expectedMacId } ?: return null
        val (key, kid) = channelKeys.get(mac) ?: return null
        return ChannelCrypto.seal(plain, key, kid, ChannelCrypto.Dir.P2M)
    }

    private val mainHandler: Handler? by lazy {
        if (dispatchToMain == null || scheduleDelayed == null) Handler(Looper.getMainLooper()) else null
    }

    private val bluetoothManager: BluetoothManager?
        get() = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager

    private val adapter get() = bluetoothManager?.adapter

    private val stateLock = Any()
    private val lastScanRssiByAddress = ConcurrentHashMap<String, Int>()
    private var activeScanCallback: ScanCallback? = null
    private var activeGatt: BluetoothGatt? = null
    private var discoveryGatt: BluetoothGatt? = null
    private var responseChar: BluetoothGattCharacteristic? = null

    private var pendingWritePayload: ByteArray? = null
    private var writeInFlight: Boolean = false
    private var queuedWritePayload: ByteArray? = null
    private var activePairing: ActivePairingHandshake? = null

    private var activeOperationKind: OperationKind? = null
    private var activeTargetDevice: BluetoothDevice? = null
    private var expectedMacId: String? = null
    private var retryAttempt: Int = 0
    private var allowAutoRetry: Boolean = false
    private var finalResponseDispatched: Boolean = false
    private var currentFlowState: BleFlowState = BleFlowState.IDLE

    private var pendingRssiChallenge: ChallengeMessage? = null
    private var rssiTimeoutRunnable: Runnable? = null
    private var rxTimeoutRunnable: Runnable? = null
    private var scanTimeoutRunnable: Runnable? = null
    private var operationTimeoutRunnable: Runnable? = null
    private var retryRunnable: Runnable? = null

    private var onPairAck: ((PairAck) -> Unit)? = null
    private var onChallengeReceived: ((ChallengeMessage, Int?) -> Unit)? = null
    private var onAuthStatus: ((AuthStatus) -> Unit)? = null
    private var onError: ((String) -> Unit)? = null
    private var onScanTimeoutCallback: (() -> Unit)? = null
    private var onStateChanged: ((BleFlowState, String) -> Unit)? = null

    fun setOnStateChangedListener(listener: ((BleFlowState, String) -> Unit)?) {
        synchronized(stateLock) {
            onStateChanged = listener
        }
    }

    fun currentState(): BleFlowState = synchronized(stateLock) { currentFlowState }

    private fun updateState(state: BleFlowState, detail: String = "") {
        val cb = synchronized(stateLock) {
            currentFlowState = state
            onStateChanged
        }
        if (cb != null) {
            postMain { cb(state, detail) }
        }
    }

    private fun postMain(block: () -> Unit) {
        val customDispatcher = dispatchToMain
        if (customDispatcher != null) {
            customDispatcher(block)
            return
        }
        val handler = mainHandler
        if (handler == null || Looper.myLooper() == Looper.getMainLooper()) {
            block()
        } else {
            handler.post(block)
        }
    }

    private fun postDelayedTask(delayMs: Long, runnable: Runnable) {
        val custom = scheduleDelayed
        if (custom != null) {
            custom(delayMs, runnable)
            return
        }
        mainHandler?.postDelayed(runnable, delayMs)
    }

    private fun removeDelayedTask(runnable: Runnable) {
        val custom = cancelScheduled
        if (custom != null) {
            custom(runnable)
            return
        }
        mainHandler?.removeCallbacks(runnable)
    }

    fun startScan(
        onDeviceFound: (BluetoothDevice, String, Int) -> Unit,
        onScanError: (String) -> Unit,
        onScanTimeout: (() -> Unit)? = null
    ) {
        if (!BlePermissionHelper.hasScanPermission(context)) {
            updateState(BleFlowState.ERROR, "Bluetooth scan permission required")
            postMain { onScanError("Bluetooth scan permission is required.") }
            return
        }

        val btAdapter = adapter
        if (btAdapter == null || !btAdapter.isEnabled) {
            updateState(BleFlowState.ERROR, "Bluetooth turned off")
            postMain { onScanError("Bluetooth is turned off. Enable Bluetooth to scan.") }
            return
        }

        val scanner = try {
            btAdapter.bluetoothLeScanner
        } catch (e: Exception) {
            updateState(BleFlowState.ERROR, "Scanner unavailable")
            postMain { onScanError("Bluetooth LE scanner unavailable: ${e.message}") }
            return
        }
        if (scanner == null) {
            updateState(BleFlowState.ERROR, "Scanner unavailable")
            postMain { onScanError("Bluetooth LE scanner unavailable (enable Bluetooth).") }
            return
        }

        stopScan()
        synchronized(stateLock) {
            onScanTimeoutCallback = onScanTimeout
        }

        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(SERVICE_UUID))
            .build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()

        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val device = result.device ?: return
                val addr = device.address
                if (!addr.isNullOrBlank()) {
                    lastScanRssiByAddress[addr] = result.rssi
                }
                val advertisedName = result.scanRecord?.deviceName
                val deviceName = if (advertisedName != null) {
                    advertisedName
                } else if (BlePermissionHelper.hasConnectPermission(context)) {
                    try {
                        device.name
                    } catch (_: SecurityException) {
                        null
                    }
                } else {
                    null
                } ?: "Fingo"
                postMain { onDeviceFound(device, deviceName, result.rssi) }
            }

            override fun onScanFailed(errorCode: Int) {
                cancelScanTimer()
                synchronized(stateLock) {
                    if (activeScanCallback === this) {
                        activeScanCallback = null
                    }
                }
                updateState(BleFlowState.ERROR, "BLE scan failed ($errorCode)")
                postMain { onScanError("BLE scan failed with error code $errorCode") }
            }
        }

        synchronized(stateLock) {
            activeScanCallback = callback
        }
        updateState(BleFlowState.SCANNING, "Looking for your Mac…")
        scheduleScanTimeout()

        try {
            scanner.startScan(listOf(filter), settings, callback)
        } catch (se: SecurityException) {
            cancelScanTimer()
            synchronized(stateLock) {
                if (activeScanCallback === callback) activeScanCallback = null
            }
            updateState(BleFlowState.ERROR, "Scan permission denied")
            postMain { onScanError("Bluetooth scan permission denied: ${se.message}") }
        } catch (ise: IllegalStateException) {
            cancelScanTimer()
            synchronized(stateLock) {
                if (activeScanCallback === callback) activeScanCallback = null
            }
            updateState(BleFlowState.ERROR, "Bluetooth unavailable")
            postMain { onScanError("Bluetooth adapter unavailable: ${ise.message}") }
        } catch (e: Exception) {
            cancelScanTimer()
            synchronized(stateLock) {
                if (activeScanCallback === callback) activeScanCallback = null
            }
            updateState(BleFlowState.ERROR, "Scan failed")
            postMain { onScanError("Failed to start BLE scan: ${e.message}") }
        }
    }

    fun stopScan() {
        cancelScanTimer()
        val cb = synchronized(stateLock) {
            onScanTimeoutCallback = null
            activeScanCallback.also { activeScanCallback = null }
        } ?: return

        val shouldMoveToIdle = synchronized(stateLock) {
            currentFlowState == BleFlowState.SCANNING
        }
        if (shouldMoveToIdle) {
            updateState(BleFlowState.IDLE, "Scan stopped")
        }

        if (!BlePermissionHelper.hasScanPermission(context)) {
            return
        }
        val btAdapter = adapter ?: return
        if (!btAdapter.isEnabled) {
            return
        }
        try {
            btAdapter.bluetoothLeScanner?.stopScan(cb)
        } catch (_: SecurityException) {
            // Permission revoked mid-scan
        } catch (_: IllegalStateException) {
            // Adapter turned off mid-scan
        } catch (_: Exception) {
            // Defensive guard for vendor BLE stack quirks
        }
    }

    /**
     * Pairing v2: Never sends the 6-digit pairing code over BLE. Performs ephemeral P-256 ECDH,
     * PBKDF2+HKDF key derivation, and mutual HMAC confirmation.
     */
    fun pairMac(
        device: BluetoothDevice,
        deviceId: String,
        pairingCode: String,
        deviceName: String? = Build.MODEL,
        identityKeyProvider: (ByteArray, String) -> Pair<String, String?>,
        onResult: (PairAck) -> Unit,
        onError: (String) -> Unit
    ) {
        val ephKeyPair = PairingSessionCrypto.generateEphemeralKeyPair()
        val ephX963 = ProtocolCodec.encodePublicKeyX963(ephKeyPair.public as ECPublicKey)
        val ephX963B64 = Base64.getEncoder().encodeToString(ephX963)
        val initPayload = ProtocolCodec.encodePairInit(
            PairInitRequest(
                deviceId = deviceId,
                clientEphemeralX963B64 = ephX963B64,
                deviceName = deviceName
            )
        )

        synchronized(stateLock) {
            resetCallbacksLocked()
            this.activeOperationKind = OperationKind.PAIR
            this.activeTargetDevice = device
            this.retryAttempt = 0
            this.allowAutoRetry = true
            this.finalResponseDispatched = false
            this.onPairAck = onResult
            this.onError = onError
            this.activePairing = ActivePairingHandshake(
                deviceId = deviceId,
                deviceName = deviceName,
                pairingCode = pairingCode,
                ephKeyPair = ephKeyPair,
                ephPubX963 = ephX963,
                ephPubX963B64 = ephX963B64,
                identityKeyProvider = identityKeyProvider
            )
            this.pendingWritePayload = initPayload
        }
        updateState(BleFlowState.PAIRING, "Connecting for Pairing v2...")
        connectGatt(device)
    }

    fun requestChallenge(
        device: BluetoothDevice,
        expectedMacId: String? = null,
        onChallenge: (ChallengeMessage, Int?) -> Unit,
        onStatus: (AuthStatus) -> Unit,
        onError: (String) -> Unit
    ) {
        if (requireEncryption && (expectedMacId.isNullOrBlank() || channelKeys.get(expectedMacId.trim()) == null)) {
            updateState(BleFlowState.ERROR, "Encryption key missing")
            postMain { onError("Pair again to turn on encryption for this Mac.") }
            return
        }
        synchronized(stateLock) {
            resetCallbacksLocked()
            this.activeOperationKind = OperationKind.UNLOCK
            this.activeTargetDevice = device
            this.expectedMacId = expectedMacId?.trim()?.ifEmpty { null }
            this.retryAttempt = 0
            this.allowAutoRetry = true
            this.finalResponseDispatched = false
            this.onChallengeReceived = onChallenge
            this.onAuthStatus = onStatus
            this.onError = onError
            this.pendingWritePayload = sealOut(ProtocolCodec.encodeChallengeRequest())
        }
        updateState(BleFlowState.CONNECTING, "Connecting to Mac...")
        connectGatt(device)
    }

    internal fun installCallbacksForTest(
        expectedMacId: String? = null,
        onPairAck: ((PairAck) -> Unit)? = null,
        onChallenge: ((ChallengeMessage, Int?) -> Unit)? = null,
        onAuthStatus: ((AuthStatus) -> Unit)? = null,
        onError: ((String) -> Unit)? = null,
        onStateChanged: ((BleFlowState, String) -> Unit)? = null
    ) {
        synchronized(stateLock) {
            resetCallbacksLocked()
            this.expectedMacId = expectedMacId?.trim()?.ifEmpty { null }
            this.onPairAck = onPairAck
            this.onChallengeReceived = onChallenge
            this.onAuthStatus = onAuthStatus
            this.onError = onError
            if (onStateChanged != null) {
                this.onStateChanged = onStateChanged
            }
        }
    }

    internal fun simulateRetryCheckForTest(
        reason: String,
        targetDevice: BluetoothDevice? = null,
        markFinalResponseSent: Boolean = false
    ): Boolean {
        synchronized(stateLock) {
            if (targetDevice != null) {
                activeTargetDevice = targetDevice
                activeOperationKind = OperationKind.UNLOCK
                allowAutoRetry = true
            }
            if (markFinalResponseSent) {
                finalResponseDispatched = true
            }
        }
        return tryScheduleRetry(reason)
    }

    fun submitAuthResponse(authResponse: AuthResponse) {
        synchronized(stateLock) {
            finalResponseDispatched = true
            allowAutoRetry = false
        }
        updateState(BleFlowState.SENDING_AUTH, "Sending signed AUTH_RESP...")
        scheduleOperationTimeout()
        val payload = sealOut(ProtocolCodec.encodeAuthResponse(authResponse))
        if (payload == null) { failAndDisconnect("Encryption key missing. Pair again."); return }
        enqueueGattWriteOrFail(payload, "Failed to write signed authentication response.")
    }

    fun onAppBackgrounded() {
        stopScan()
        disconnect()
    }

    fun disconnect() {
        cancelTimers()
        synchronized(stateLock) { iconRx = null; iconId = null }
        removeDelayedTask(iconTimeout)
        val gattToClose = synchronized(stateLock) {
            val gatt = activeGatt
            activeGatt = null
            discoveryGatt = null
            responseChar = null
            pendingWritePayload = null
            queuedWritePayload = null
            writeInFlight = false
            pendingRssiChallenge = null
            activeOperationKind = null
            activeTargetDevice = null
            expectedMacId = null
            allowAutoRetry = false
            finalResponseDispatched = false
            activePairing?.scrub()
            activePairing = null
            gatt
        }
        synchronized(rxBuffer) {
            rxBuffer.reset()
        }
        if (gattToClose != null) {
            closeGattSafely(gattToClose)
        }
        val cur = synchronized(stateLock) { currentFlowState }
        if (cur != BleFlowState.PAIRED && cur != BleFlowState.UNLOCKED && cur != BleFlowState.ERROR) {
            updateState(BleFlowState.IDLE, "Disconnected")
        }
    }

    private fun closeGattSafely(gatt: BluetoothGatt) {
        try {
            if (BlePermissionHelper.hasConnectPermission(context)) {
                gatt.disconnect()
                gatt.close()
            } else {
                gatt.close()
            }
        } catch (_: SecurityException) {
            runCatching { gatt.close() }
        } catch (_: Exception) {
            // Ignore cleanup errors on already-closed GATT
        }
    }

    private fun resetCallbacksLocked() {
        onPairAck = null
        onChallengeReceived = null
        onAuthStatus = null
        onError = null
        pendingWritePayload = null
        queuedWritePayload = null
        writeInFlight = false
        pendingRssiChallenge = null
        activeOperationKind = null
        activeTargetDevice = null
        expectedMacId = null
        allowAutoRetry = false
        finalResponseDispatched = false
        activePairing?.scrub()
        activePairing = null
    }

    private fun connectGatt(device: BluetoothDevice) {
        if (!BlePermissionHelper.hasConnectPermission(context)) {
            failAndDisconnect("Bluetooth connect permission is required.")
            return
        }
        val btAdapter = adapter
        if (btAdapter == null || !btAdapter.isEnabled) {
            failAndDisconnect("Bluetooth is turned off. Enable Bluetooth to connect.")
            return
        }

        cancelOperationTimersOnly()
        // Preserve pending callbacks & payload across closing any prior GATT handle.
        val previousGatt = synchronized(stateLock) {
            val prev = activeGatt
            activeGatt = null
            discoveryGatt = null
            responseChar = null
            writeInFlight = false
            queuedWritePayload = null
            pendingRssiChallenge = null
            prev
        }
        synchronized(rxBuffer) {
            rxBuffer.reset()
        }
        if (previousGatt != null) {
            closeGattSafely(previousGatt)
        }

        scheduleOperationTimeout()

        val gatt = try {
            device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
        } catch (se: SecurityException) {
            failAndDisconnect("Bluetooth connect permission denied: ${se.message}")
            return
        } catch (e: Exception) {
            failAndDisconnect("Failed to initiate GATT connection: ${e.message}")
            return
        }

        if (gatt == null) {
            failAndDisconnect("Failed to create GATT client connection.")
            return
        }

        synchronized(stateLock) {
            activeGatt = gatt
        }
    }

    private fun tryScheduleRetry(reason: String): Boolean {
        val (shouldRetry, attemptNum, device, kind) = synchronized(stateLock) {
            val dev = activeTargetDevice
            val op = activeOperationKind
            val canRetry = allowAutoRetry &&
                !finalResponseDispatched &&
                dev != null &&
                op != null &&
                retryAttempt < MAX_TRANSIENT_RETRIES &&
                (op == OperationKind.UNLOCK || (activePairing?.derivedKey == null))
            if (canRetry) {
                retryAttempt += 1
                val nextAttempt = retryAttempt
                // Restore initial request payload for retry
                pendingWritePayload = when (op) {
                    OperationKind.UNLOCK -> sealOut(ProtocolCodec.encodeChallengeRequest())
                    OperationKind.PAIR -> activePairing?.let { hs ->
                        ProtocolCodec.encodePairInit(
                            PairInitRequest(
                                deviceId = hs.deviceId,
                                clientEphemeralX963B64 = hs.ephPubX963B64,
                                deviceName = hs.deviceName
                            )
                        )
                    }
                }
                Quad(true, nextAttempt, dev, op)
            } else {
                Quad(false, 0, null, null)
            }
        }

        if (!shouldRetry || device == null || kind == null) {
            return false
        }

        cancelOperationTimersOnly()
        val oldGatt = synchronized(stateLock) {
            val prev = activeGatt
            activeGatt = null
            discoveryGatt = null
            responseChar = null
            writeInFlight = false
            queuedWritePayload = null
            pendingRssiChallenge = null
            prev
        }
        synchronized(rxBuffer) { rxBuffer.reset() }
        if (oldGatt != null) {
            closeGattSafely(oldGatt)
        }

        updateState(
            BleFlowState.RETRYING,
            "BLE dropped ($reason). Retrying ($attemptNum/$MAX_TRANSIENT_RETRIES)..."
        )
        val delayMs = 450L * attemptNum
        val r = Runnable {
            synchronized(stateLock) { retryRunnable = null }
            val stillValid = synchronized(stateLock) { activeTargetDevice === device && activeOperationKind == kind }
            if (stillValid) {
                updateState(
                    if (kind == OperationKind.PAIR) BleFlowState.PAIRING else BleFlowState.CONNECTING,
                    "Reconnecting (attempt $attemptNum/$MAX_TRANSIENT_RETRIES)..."
                )
                connectGatt(device)
            }
        }
        synchronized(stateLock) { retryRunnable = r }
        postDelayedTask(delayMs, r)
        return true
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    private fun startDiscoveryOnce(gatt: BluetoothGatt) {
        if (!isCurrentGatt(gatt)) return
        synchronized(stateLock) {
            if (discoveryGatt === gatt) return
            discoveryGatt = gatt
        }
        try {
            if (!gatt.discoverServices()) failAndDisconnect("Failed to start GATT service discovery.")
        } catch (e: Exception) {
            failAndDisconnect("Service discovery failed: ${e.message}")
        }
    }

    private fun isCurrentGatt(gatt: BluetoothGatt): Boolean {
        return synchronized(stateLock) { activeGatt === gatt }
    }

    private fun failAndDisconnect(message: String) {
        Log.e("MacBio", "FAIL: $message")
        val errorCb = synchronized(stateLock) {
            val cb = onError
            resetCallbacksLocked()
            cb
        }
        updateState(BleFlowState.ERROR, message)
        disconnect()
        if (errorCb != null) {
            postMain { errorCb(message) }
        }
    }

    private val gattCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            Log.d("MacBio", "connState status=$status newState=$newState current=${isCurrentGatt(gatt)}")
            if (!isCurrentGatt(gatt)) {
                closeGattSafely(gatt)
                return
            }
            if (status != BluetoothGatt.GATT_SUCCESS) {
                if (!tryScheduleRetry("GATT status $status")) {
                    failAndDisconnect("GATT connection error: $status")
                }
                return
            }
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                updateState(BleFlowState.CONNECTED, "Connected to Mac GATT")
                try {
                    // KEEP: No requestMtu() + 700ms delayed discoverServices() for Note 8 / macOS reliability.
                    postDelayedTask(700L, Runnable { startDiscoveryOnce(gatt) })
                } catch (e: Exception) {
                    failAndDisconnect("GATT connection setup failed: ${e.message}")
                }
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                val hadPendingCallbacks = synchronized(stateLock) {
                    onPairAck != null || onAuthStatus != null || onChallengeReceived != null
                }
                if (hadPendingCallbacks) {
                    if (!tryScheduleRetry("unexpected disconnect")) {
                        failAndDisconnect("Disconnected from Mac before completing flow.")
                    }
                } else {
                    disconnect()
                }
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            startDiscoveryOnce(gatt)
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            Log.d("MacBio", "servicesDiscovered status=$status services=${gatt.services.map { it.uuid }}")
            if (!isCurrentGatt(gatt)) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                if (!tryScheduleRetry("service discovery $status")) {
                    failAndDisconnect("Service discovery failed: $status")
                }
                return
            }
            val service = gatt.getService(SERVICE_UUID)
            if (service == null) {
                failAndDisconnect("This isn't a Fingo Mac.")
                return
            }
            val challengeChar = service.getCharacteristic(CHALLENGE_CHAR_UUID)
            val respChar = service.getCharacteristic(RESPONSE_CHAR_UUID)
            if (challengeChar == null || respChar == null) {
                failAndDisconnect("Required GATT characteristics missing.")
                return
            }

            synchronized(stateLock) {
                if (activeGatt !== gatt) return
                responseChar = respChar
            }

            try {
                gatt.setCharacteristicNotification(challengeChar, true)
                val cccd = challengeChar.getDescriptor(CCCD_UUID)
                if (cccd != null) {
                    if (!writeDescriptorCompat(gatt, cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)) {
                        failAndDisconnect("Failed to write notification descriptor.")
                    }
                } else {
                    flushPendingWrite(gatt, respChar)
                }
            } catch (e: Exception) {
                failAndDisconnect("Failed to enable GATT notifications: ${e.message}")
            }
        }

        override fun onDescriptorWrite(
            gatt: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int
        ) {
            Log.d("MacBio", "descriptorWrite status=$status")
            if (!isCurrentGatt(gatt)) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                failAndDisconnect("Failed to subscribe to notifications: $status")
                return
            }
            val respChar = synchronized(stateLock) { responseChar } ?: return
            flushPendingWrite(gatt, respChar)
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int
        ) {
            if (!isCurrentGatt(gatt)) return
            Log.d("MacBio", "characteristicWrite status=$status")
            if (status != BluetoothGatt.GATT_SUCCESS) {
                failAndDisconnect("GATT characteristic write failed: $status")
                return
            }
            val (nextPayload, respChar) = synchronized(stateLock) {
                writeInFlight = false
                val next = queuedWritePayload
                queuedWritePayload = null
                next to responseChar
            }
            if (nextPayload != null && respChar != null) {
                enqueueGattWriteOrFail(nextPayload, "Failed to write queued GATT message.")
            }
        }

        override fun onReadRemoteRssi(gatt: BluetoothGatt, rssi: Int, status: Int) {
            if (!isCurrentGatt(gatt)) return
            Log.d("MacBio", "onReadRemoteRssi rssi=$rssi status=$status")
            val challengeToDeliver = synchronized(stateLock) {
                pendingRssiChallenge.also { pendingRssiChallenge = null }
            } ?: return
            cancelRssiTimer()
            val fallbackRssi = gatt.device?.address?.let { lastScanRssiByAddress[it] }
            val effectiveRssi = if (status == BluetoothGatt.GATT_SUCCESS) rssi else fallbackRssi
            deliverChallenge(challengeToDeliver, effectiveRssi)
        }

        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic
        ) {
            if (!isCurrentGatt(gatt)) return
            @Suppress("DEPRECATION")
            val bytes = characteristic.value ?: return
            handleIncomingBytes(bytes)
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray
        ) {
            if (!isCurrentGatt(gatt)) return
            handleIncomingBytes(value)
        }
    }

    private fun flushPendingWrite(gatt: BluetoothGatt, respChar: BluetoothGattCharacteristic) {
        val payload = synchronized(stateLock) {
            pendingWritePayload.also { pendingWritePayload = null }
        } ?: return
        Log.d("MacBio", "writing ${payload.size} bytes to response char")
        synchronized(stateLock) { writeInFlight = true }
        val ok = writeCharacteristicCompat(gatt, respChar, payload)
        Log.d("MacBio", "write queued ok=$ok")
        if (!ok) {
            synchronized(stateLock) { writeInFlight = false }
            failAndDisconnect("Failed to write request to Mac GATT service.")
        }
    }

    private fun enqueueGattWriteOrFail(payload: ByteArray, failureMessage: String) {
        val (gatt, char, inFlight) = synchronized(stateLock) {
            if (activeGatt == null || responseChar == null) {
                Triple(null, null, false)
            } else if (writeInFlight) {
                queuedWritePayload = payload
                Triple(activeGatt, responseChar, true)
            } else {
                writeInFlight = true
                Triple(activeGatt, responseChar, false)
            }
        }
        if (gatt == null || char == null) {
            failAndDisconnect("Not connected to Mac GATT service.")
            return
        }
        if (inFlight) {
            return
        }
        if (!BlePermissionHelper.hasConnectPermission(context)) {
            synchronized(stateLock) { writeInFlight = false }
            failAndDisconnect("Bluetooth connect permission missing.")
            return
        }
        val ok = writeCharacteristicCompat(gatt, char, payload)
        if (!ok) {
            synchronized(stateLock) { writeInFlight = false }
            failAndDisconnect(failureMessage)
        }
    }

    private val rxBuffer = java.io.ByteArrayOutputStream()

    /**
     * Notifications arrive in 20-byte MTU chunks; reassemble until JSON braces balance.
     * Enforces leading-brace validation, 16 KB buffer cap, max nesting depth 16, and 5s partial timeout.
     */
    // ---- one-off picture of the paired Mac (display only) ----
    /** Return true if the picture for this look is not stored yet. Set by the UI. */
    @Volatile var iconPolicy: ((MacLook) -> Boolean)? = null
    /** Called on the main thread with (iconId, png) once a verified picture arrived. */
    @Volatile var onIconReceived: ((String, ByteArray) -> Unit)? = null
    private var iconRx: MacIconReceiver? = null
    private var iconId: String? = null
    private val iconTimeout = Runnable { abortIconFetch() }

    private fun abortIconFetch() {
        val had = synchronized(stateLock) { val h = iconRx != null; iconRx = null; iconId = null; h }
        removeDelayedTask(iconTimeout)
        if (had) disconnect()
    }

    /** After a successful pairing/unlock: fetch the Mac's picture on this same connection, else just disconnect. */
    private fun finishOrFetchIcon(look: MacLook?) {
        val id = look?.iconId
        val (gatt, char) = synchronized(stateLock) { activeGatt to responseChar }
        if (look == null || id == null || gatt == null || char == null || iconPolicy?.invoke(look) != true) {
            disconnect(); return
        }
        val chan = channelKeyForCurrentPeer()
        val req = """{"v":2,"type":"ICON_REQ","iconId":"$id"}""".toByteArray()
        val wire = if (chan != null) ChannelCrypto.seal(req, chan.first, chan.second, ChannelCrypto.Dir.P2M) else if (requireEncryption) null else req
        if (wire == null) { disconnect(); return }
        synchronized(stateLock) { iconRx = MacIconReceiver(id, channel = chan); iconId = id }
        postDelayedTask(45_000L, iconTimeout)
        val ok = writeCharacteristicCompat(gatt, char, wire)
        if (!ok) abortIconFetch()
    }

    private fun handleIconBytes(rx: MacIconReceiver, bytes: ByteArray) {
        when (val r = rx.feed(bytes)) {
            is MacIconReceiver.Result.Progress -> Unit
            is MacIconReceiver.Result.Failed -> { Log.w("MacBio", "icon fetch failed: ${r.reason}"); abortIconFetch() }
            is MacIconReceiver.Result.Done -> {
                val id = synchronized(stateLock) { val i = iconId; iconRx = null; iconId = null; i }
                removeDelayedTask(iconTimeout)
                if (id != null) postMain { onIconReceived?.invoke(id, r.png) }
                disconnect()
            }
        }
    }

    internal fun handleIncomingBytes(bytes: ByteArray) {
        if (bytes.isEmpty()) return
        synchronized(stateLock) { iconRx }?.let { handleIconBytes(it, bytes); return }
        var overflowError: String? = null
        var malformedError: String? = null

        val complete: ByteArray? = synchronized(rxBuffer) {
            var slice = bytes
            if (rxBuffer.size() == 0) {
                val startIdx = slice.indexOfFirst { b ->
                    val c = b.toInt() and 0xFF
                    c != 0x20 && c != 0x09 && c != 0x0A && c != 0x0D
                }
                if (startIdx == -1) {
                    return@synchronized null
                }
                if (slice[startIdx] != '{'.code.toByte()) {
                    rxBuffer.reset()
                    malformedError = "Incoming BLE frame did not start with JSON object"
                    return@synchronized null
                }
                if (startIdx > 0) {
                    slice = slice.copyOfRange(startIdx, slice.size)
                }
                scheduleRxTimeout()
            }

            if (rxBuffer.size() + slice.size > ProtocolCodec.MAX_INCOMING_FRAME_BYTES) {
                rxBuffer.reset()
                cancelRxTimeout()
                overflowError = "Incoming BLE frame exceeded ${ProtocolCodec.MAX_INCOMING_FRAME_BYTES} byte limit"
                return@synchronized null
            }

            rxBuffer.write(slice)
            val all = rxBuffer.toByteArray()
            var depth = 0
            var seenOpenBrace = false
            var inStr = false
            var esc = false
            for (b in all) {
                val c = b.toInt() and 0xFF
                if (inStr) {
                    if (esc) {
                        esc = false
                    } else if (c == 0x5C) { // '\'
                        esc = true
                    } else if (c == 0x22) { // '"'
                        inStr = false
                    }
                } else if (c == 0x22) {
                    inStr = true
                } else if (c == 0x7B) { // '{'
                    seenOpenBrace = true
                    depth++
                    if (depth > ProtocolCodec.MAX_JSON_DEPTH) {
                        rxBuffer.reset()
                        cancelRxTimeout()
                        malformedError = "Incoming JSON nesting exceeded limit"
                        return@synchronized null
                    }
                } else if (c == 0x7D) { // '}'
                    depth--
                    if (depth < 0) {
                        rxBuffer.reset()
                        cancelRxTimeout()
                        malformedError = "Unmatched JSON closing brace"
                        return@synchronized null
                    }
                }
            }

            if (seenOpenBrace && depth == 0 && !inStr) {
                rxBuffer.reset()
                cancelRxTimeout()
                all
            } else {
                null
            }
        }

        if (overflowError != null) {
            failAndDisconnect(overflowError!!)
            return
        }
        if (malformedError != null) {
            failAndDisconnect(malformedError!!)
            return
        }
        if (complete == null) return
        handleCompleteMessage(complete)
    }

    /** Channel key of the peer we are talking to: the one just negotiated while pairing, else the paired Mac's stored key. */
    @Volatile private var lastChannelMacId: String? = null

    private fun channelKeyForCurrentPeer(): Pair<java.security.Key, String>? {
        val (hs, mac) = synchronized(stateLock) { activePairing to expectedMacId }
        hs?.channelKey?.let { return javax.crypto.spec.SecretKeySpec(it, "AES") to ChannelCrypto.keyId(it) }
        return (mac ?: lastChannelMacId)?.let { channelKeys.get(it) }
    }

    /** Decrypts an incoming frame; only refusals and the first pairing messages may arrive in the clear. */
    private fun handleCompleteMessage(bytes: ByteArray) {
        val env = ChannelCrypto.parse(bytes)
        if (env != null) {
            val chan = channelKeyForCurrentPeer()
            if (chan == null || chan.second != env.kid) { failAndDisconnect("The Mac used an unknown encryption key. Pair again."); return }
            val plain = ChannelCrypto.open(env, chan.first, ChannelCrypto.Dir.M2P)
            if (plain == null) { failAndDisconnect("Could not verify the Mac's encrypted reply."); return }
            handlePlainMessage(plain)
            return
        }
        if (requireEncryption && !cleartextAllowed(bytes)) {
            failAndDisconnect("Refused an unencrypted reply from the Mac.")
            return
        }
        handlePlainMessage(bytes)
    }

    private fun cleartextAllowed(bytes: ByteArray): Boolean = runCatching {
        when (val m = ProtocolCodec.decodeIncomingMessage(bytes)) {
            is IncomingProtocolMessage.PairChallengeMsg -> synchronized(stateLock) { activePairing != null }
            is IncomingProtocolMessage.PairAckMsg -> m.ack.status != "PAIRED"
            is IncomingProtocolMessage.AuthStatusMsg ->
                m.authStatus.status == "DENIED" && m.authStatus.reason in setOf("unknown_channel", "encryption_required")
            else -> false
        }
    }.getOrDefault(false)

    private fun handlePlainMessage(bytes: ByteArray) {
        try {
            when (val msg = ProtocolCodec.decodeIncomingMessage(bytes)) {
                is IncomingProtocolMessage.PairChallengeMsg -> {
                    handlePairChallenge(msg.challenge)
                }
                is IncomingProtocolMessage.PairAckMsg -> {
                    handlePairAck(msg.ack)
                }
                is IncomingProtocolMessage.ChallengeMsg -> {
                    val pinnedExpected = synchronized(stateLock) { expectedMacId }
                    if (pinnedExpected != null && msg.challenge.macId.trim() != pinnedExpected) {
                        failAndDisconnect(
                            "Security error: refused challenge from unrecognized Mac (${msg.challenge.macId} != $pinnedExpected)."
                        )
                        return
                    }
                    // Pause operation timeout while waiting for RSSI + human biometric authentication.
                    cancelOperationTimeout()
                    val gatt = synchronized(stateLock) { activeGatt }
                    updateState(BleFlowState.MEASURING_RSSI, "Measuring Mac RSSI...")
                    measureRssiThenDeliver(gatt, msg.challenge)
                }
                is IncomingProtocolMessage.AuthStatusMsg -> {
                    cancelOperationTimeout()
                    val cb = synchronized(stateLock) {
                        val statusCb = onAuthStatus
                        resetCallbacksLocked()
                        statusCb
                    }
                    updateState(
                        if (msg.authStatus.status == "UNLOCKED") BleFlowState.UNLOCKED else BleFlowState.ERROR,
                        "${msg.authStatus.status} (${msg.authStatus.reason})"
                    )
                    if (cb != null) {
                        postMain { cb(msg.authStatus) }
                    }
                    finishOrFetchIcon(if (msg.authStatus.status == "UNLOCKED") msg.authStatus.mac else null)
                }
            }
        } catch (e: Exception) {
            failAndDisconnect("Protocol decode error: ${e.message}")
        }
    }

    private fun handlePairChallenge(challenge: PairChallengeResponse) {
        val handshake = synchronized(stateLock) { activePairing }
        if (handshake == null) {
            failAndDisconnect("Unexpected PAIR_CHALLENGE outside active pairing flow.")
            return
        }

        try {
            updateState(BleFlowState.PAIRING, "Deriving ECDH+HMAC pairing proof...")
            val pairSessionIdBytes = Base64.getDecoder().decode(challenge.pairSessionIdB64)
            val macEphBytes = Base64.getDecoder().decode(challenge.macEphemeralX963B64)
            val kPair = PairingSessionCrypto.derivePairingKey(
                ephemeralPrivateKey = handshake.ephKeyPair.private,
                clientEphemeralX963 = handshake.ephPubX963,
                macEphemeralX963 = macEphBytes,
                pairingCode = handshake.pairingCode,
                pairSessionId = pairSessionIdBytes
            )
            val (identityPubB64, attestationSummary) = handshake.identityKeyProvider(pairSessionIdBytes, challenge.macId)
            val clientProofB64 = PairingSessionCrypto.computeClientProofB64(
                kPair = kPair,
                macId = challenge.macId,
                pairSessionIdB64 = challenge.pairSessionIdB64,
                deviceId = handshake.deviceId,
                clientEphemeralX963B64 = handshake.ephPubX963B64,
                macEphemeralX963B64 = challenge.macEphemeralX963B64,
                publicKeyX963B64 = identityPubB64
            )

            synchronized(stateLock) {
                handshake.pairingCode = ""
                handshake.derivedKey = kPair
                handshake.channelKey = ChannelCrypto.deriveKey(kPair)
                handshake.pairSessionIdB64 = challenge.pairSessionIdB64
                handshake.macId = challenge.macId
                handshake.macEphX963B64 = challenge.macEphemeralX963B64
                handshake.identityPubX963B64 = identityPubB64
                finalResponseDispatched = true
                allowAutoRetry = false
            }

            val confirmPayload = ProtocolCodec.encodePairConfirm(
                PairConfirmRequest(
                    pairSessionIdB64 = challenge.pairSessionIdB64,
                    deviceId = handshake.deviceId,
                    publicKeyX963B64 = identityPubB64,
                    clientProofB64 = clientProofB64,
                    keyAttestationSummary = attestationSummary,
                    deviceName = handshake.deviceName
                )
            )
            scheduleOperationTimeout()
            enqueueGattWriteOrFail(confirmPayload, "Failed to write PAIR_CONFIRM to Mac GATT service.")
        } catch (e: Exception) {
            failAndDisconnect("Pairing key confirmation failed: ${e.message}")
        }
    }

    private fun handlePairAck(ack: PairAck) {
        cancelOperationTimeout()
        val (cb, errCb, handshake) = synchronized(stateLock) {
            val ackCb = onPairAck
            val errorCb = onError
            val hs = activePairing
            activePairing = null
            onPairAck = null
            onError = null
            pendingWritePayload = null
            queuedWritePayload = null
            writeInFlight = false
            Triple(ackCb, errorCb, hs)
        }

        if (ack.status == "PAIRED") {
            val kPair = handshake?.derivedKey
            val sessId = handshake?.pairSessionIdB64
            val macId = handshake?.macId
            val macEph = handshake?.macEphX963B64
            val idPub = handshake?.identityPubX963B64
            val verified = kPair != null &&
                sessId != null &&
                macId != null &&
                macEph != null &&
                idPub != null &&
                macId == ack.macId &&
                PairingSessionCrypto.verifyMacProof(
                    kPair = kPair,
                    macProofB64 = ack.macProofB64,
                    macId = macId,
                    pairSessionIdB64 = sessId,
                    deviceId = handshake.deviceId,
                    clientEphemeralX963B64 = handshake.ephPubX963B64,
                    macEphemeralX963B64 = macEph,
                    publicKeyX963B64 = idPub
                )
            if (verified) {
                val ck = handshake?.channelKey
                val stored = ck != null && runCatching { (channelKeys as? AndroidChannelKeys)?.put(ack.macId, ck) }.isSuccess
                if (stored) lastChannelMacId = ack.macId
                if (!stored && requireEncryption) {
                    handshake?.scrub()
                    failAndDisconnect("Could not store the encryption key.")
                    return
                }
            }
            handshake?.scrub()
            if (!verified) {
                updateState(BleFlowState.ERROR, "Mac failed pairing proof")
                disconnect()
                val msg = "Security error: Mac failed pairing key confirmation proof."
                Log.e("MacBio", "FAIL: $msg")
                if (errCb != null) {
                    postMain { errCb(msg) }
                }
                return
            }
            updateState(BleFlowState.PAIRED, "Paired with ${ack.macId}")
        } else {
            handshake?.scrub()
            updateState(BleFlowState.ERROR, "Pairing denied (${ack.reason ?: "denied"})")
        }

        if (cb != null) {
            postMain { cb(ack) }
        }
        finishOrFetchIcon(if (ack.status == "PAIRED") ack.mac else null)
    }

    private fun measureRssiThenDeliver(gatt: BluetoothGatt?, challenge: ChallengeMessage) {
        val fallbackRssi = gatt?.device?.address?.let { lastScanRssiByAddress[it] }
        if (gatt == null || !BlePermissionHelper.hasConnectPermission(context)) {
            deliverChallenge(challenge, fallbackRssi)
            return
        }

        synchronized(stateLock) {
            pendingRssiChallenge = challenge
        }
        scheduleRssiTimeout(challenge, fallbackRssi)

        val started = try {
            gatt.readRemoteRssi()
        } catch (_: Exception) {
            false
        }
        if (!started) {
            cancelRssiTimer()
            synchronized(stateLock) { pendingRssiChallenge = null }
            deliverChallenge(challenge, fallbackRssi)
        }
    }

    private fun deliverChallenge(challenge: ChallengeMessage, rssi: Int?) {
        val cb = synchronized(stateLock) { onChallengeReceived }
        if (cb != null) {
            updateState(BleFlowState.AWAITING_BIOMETRIC, "Waiting for biometric check...")
            postMain { cb(challenge, rssi) }
        }
    }

    private fun scheduleRxTimeout() {
        cancelRxTimeout()
        val runnable = Runnable {
            val hadPartial = synchronized(rxBuffer) {
                val nonEmpty = rxBuffer.size() > 0
                if (nonEmpty) rxBuffer.reset()
                nonEmpty
            }
            if (hadPartial) {
                failAndDisconnect("Timed out waiting for remaining BLE notification chunks.")
            }
        }
        synchronized(stateLock) { rxTimeoutRunnable = runnable }
        postDelayedTask(RX_PARTIAL_TIMEOUT_MS, runnable)
    }

    private fun cancelRxTimeout() {
        val r = synchronized(stateLock) { rxTimeoutRunnable.also { rxTimeoutRunnable = null } }
        if (r != null) removeDelayedTask(r)
    }

    private fun scheduleRssiTimeout(challenge: ChallengeMessage, fallbackRssi: Int?) {
        cancelRssiTimer()
        val runnable = Runnable {
            val ch = synchronized(stateLock) { pendingRssiChallenge.also { pendingRssiChallenge = null } }
            if (ch != null) {
                deliverChallenge(ch, fallbackRssi)
            }
        }
        synchronized(stateLock) { rssiTimeoutRunnable = runnable }
        postDelayedTask(RSSI_READ_TIMEOUT_MS, runnable)
    }

    private fun cancelRssiTimer() {
        val r = synchronized(stateLock) { rssiTimeoutRunnable.also { rssiTimeoutRunnable = null } }
        if (r != null) removeDelayedTask(r)
    }

    private fun scheduleScanTimeout() {
        cancelScanTimer()
        val runnable = Runnable {
            val cb = synchronized(stateLock) { onScanTimeoutCallback }
            val stillScanning = synchronized(stateLock) { activeScanCallback != null }
            if (stillScanning) {
                stopScan()
                updateState(BleFlowState.IDLE, "Scan timed out (20s)")
                if (cb != null) {
                    postMain { cb() }
                }
            }
        }
        synchronized(stateLock) { scanTimeoutRunnable = runnable }
        postDelayedTask(SCAN_TIMEOUT_MS, runnable)
    }

    private fun cancelScanTimer() {
        val r = synchronized(stateLock) { scanTimeoutRunnable.also { scanTimeoutRunnable = null } }
        if (r != null) removeDelayedTask(r)
    }

    private fun scheduleOperationTimeout() {
        cancelOperationTimeout()
        val runnable = Runnable {
            val active = synchronized(stateLock) {
                onPairAck != null || onAuthStatus != null || onChallengeReceived != null
            }
            if (active) {
                failAndDisconnect("BLE operation timed out. Make sure Fingo is running on your Mac.")
            }
        }
        synchronized(stateLock) { operationTimeoutRunnable = runnable }
        postDelayedTask(OPERATION_TIMEOUT_MS, runnable)
    }

    private fun cancelOperationTimeout() {
        val r = synchronized(stateLock) { operationTimeoutRunnable.also { operationTimeoutRunnable = null } }
        if (r != null) removeDelayedTask(r)
    }

    private fun cancelRetryTimer() {
        val r = synchronized(stateLock) { retryRunnable.also { retryRunnable = null } }
        if (r != null) removeDelayedTask(r)
    }

    private fun cancelOperationTimersOnly() {
        cancelRxTimeout()
        cancelRssiTimer()
        cancelOperationTimeout()
        cancelRetryTimer()
    }

    private fun cancelTimers() {
        cancelOperationTimersOnly()
        cancelScanTimer()
    }

    private fun writeCharacteristicCompat(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray
    ): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                gatt.writeCharacteristic(
                    characteristic,
                    value,
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                ) == BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                characteristic.value = value
                @Suppress("DEPRECATION")
                characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                @Suppress("DEPRECATION")
                gatt.writeCharacteristic(characteristic)
            }
        } catch (_: SecurityException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    private fun writeDescriptorCompat(
        gatt: BluetoothGatt,
        descriptor: BluetoothGattDescriptor,
        value: ByteArray
    ): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                gatt.writeDescriptor(descriptor, value) == BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                descriptor.value = value
                @Suppress("DEPRECATION")
                gatt.writeDescriptor(descriptor)
            }
        } catch (_: SecurityException) {
            false
        } catch (_: Exception) {
            false
        }
    }
}

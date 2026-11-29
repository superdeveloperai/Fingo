package com.macbiounlock.passkey

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.os.Bundle
import android.util.Log
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.ui.res.stringResource
import androidx.compose.runtime.Composable
import kotlinx.coroutines.withContext
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.runtime.produceState
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.scale
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.util.Base64
import java.util.UUID
import kotlin.math.roundToInt

class MainActivity : AppCompatActivity() {
    private lateinit var bleClient: BleUnlockClient
    private val lookState = androidx.compose.runtime.mutableStateOf<MacLook?>(null)
    private val debugSoftwareSigner: DebugSoftwareKeySigner? by lazy {
        if (BuildConfig.DEBUG) DebugSoftwareKeySigner(isDebugBuild = true) else null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        bleClient = BleUnlockClient(applicationContext)

        val prefs = getSharedPreferences("macbio_prefs", MODE_PRIVATE)
        val deviceId = prefs.getString("device_id", null) ?: run {
            val generated = "android-${UUID.randomUUID().toString().take(8)}"
            prefs.edit().putString("device_id", generated).apply()
            generated
        }

        // First frame already uses the paired Mac's colour.
        val saved = loadRememberedPairedMacs(prefs)
        val activeId = prefs.getString("paired_mac_id", null)
        lookState.value = (saved.firstOrNull { it.macId == activeId } ?: saved.firstOrNull())?.look
        LauncherIcon.apply(applicationContext, lookState.value?.color)

        setContent {
            MacBioTheme(look = lookState.value) {
                MacBioUnlockScreen(
                    onActiveLookChanged = { look ->
                        lookState.value = look
                        LauncherIcon.apply(applicationContext, look?.color)
                    },
                    deviceId = deviceId,
                    bleClient = bleClient,
                    debugSoftwareSigner = debugSoftwareSigner,
                    onTriggerBiometricSign = { challenge, measuredRssi, keyManager, useDebugSoftwareKey, onSigned, onStatusUpdate, onKeyInvalidated, onAuthError ->
                        if (useDebugSoftwareKey && BuildConfig.DEBUG && debugSoftwareSigner != null) {
                            try {
                                val payload = ProtocolCodec.buildSignedPayload(
                                    nonceB64 = challenge.nonceB64,
                                    macId = challenge.macId,
                                    timestamp = challenge.timestamp,
                                    rssi = measuredRssi
                                )
                                val sigB64 = debugSoftwareSigner!!.signChallenge(payload)
                                Log.w("MacBio", "DEBUG ONLY: Signed challenge with debug software key")
                                onSigned(sigB64)
                            } catch (e: Exception) {
                                onAuthError("Debug software signing failed: ${e.message}")
                            }
                        } else {
                            showBiometricPromptForChallenge(
                                challenge = challenge,
                                measuredRssi = measuredRssi,
                                keyManager = keyManager,
                                onSigned = onSigned,
                                onStatusUpdate = onStatusUpdate,
                                onKeyInvalidated = onKeyInvalidated,
                                onAuthError = onAuthError
                            )
                        }
                    }
                )
            }
        }
    }

    private fun showBiometricPromptForChallenge(
        challenge: ChallengeMessage,
        measuredRssi: Int?,
        keyManager: BiometricKeyManager,
        onSigned: (String) -> Unit,
        onStatusUpdate: (String) -> Unit,
        onKeyInvalidated: (String) -> Unit,
        onAuthError: (String) -> Unit
    ) {
        if (isFinishing || isDestroyed || !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            onAuthError("Activity is not in foreground for biometric prompt.")
            return
        }

        val canAuth = BiometricManager.from(this)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        if (canAuth != BiometricManager.BIOMETRIC_SUCCESS) {
            onAuthError("Strong biometrics unavailable or not enrolled (code $canAuth).")
            return
        }

        val executor = ContextCompat.getMainExecutor(this)
        val cryptoObject = try {
            keyManager.createCryptoObject()
        } catch (e: BiometricKeyInvalidatedException) {
            onKeyInvalidated(e.message ?: "Biometric key invalidated. Please re-pair with your Mac.")
            return
        } catch (e: Exception) {
            onAuthError("Keystore error: ${e.message}")
            return
        }

        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val signature = result.cryptoObject?.signature
                    if (signature == null) {
                        onAuthError("Biometric CryptoObject signature missing.")
                        return
                    }
                    try {
                        val payload = ProtocolCodec.buildSignedPayload(
                            nonceB64 = challenge.nonceB64,
                            macId = challenge.macId,
                            timestamp = challenge.timestamp,
                            rssi = measuredRssi
                        )
                        signature.update(payload)
                        val derBytes = signature.sign()
                        val sigB64 = Base64.getEncoder().encodeToString(derBytes)
                        onSigned(sigB64)
                    } catch (e: Exception) {
                        onAuthError("Signing failed: ${e.message}")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onAuthError("Biometric error ($errorCode): $errString")
                }

                override fun onAuthenticationFailed() {
                    // BiometricPrompt stays open for retry; keep BLE connection alive.
                    onStatusUpdate("Fingerprint not recognized. Try again.")
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Mac")
            .setSubtitle("Authenticate with fingerprint to sign challenge")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        try {
            prompt.authenticate(promptInfo, cryptoObject)
        } catch (e: Exception) {
            onAuthError("Failed to display biometric prompt: ${e.message}")
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        bleClient.stopScan()
        bleClient.disconnect()
    }
}

/** The name the owner gave the phone ("Galaxy Note8"), falling back to the model code. */
internal fun friendlyPhoneName(context: android.content.Context): String =
    runCatching { android.provider.Settings.Global.getString(context.contentResolver, "device_name") }
        .getOrNull()?.trim()?.take(40)?.takeIf { it.isNotEmpty() } ?: Build.MODEL

/** Plain-language text for a refusal reason sent by the Mac. */
internal fun friendlyDenied(reason: String?): String = when (reason) {
    "accessibility_missing" -> "Fingo needs Accessibility permission on your Mac. Open Fingo on the Mac to allow it."
    "password_not_set" -> "Add your Mac password in Fingo on your Mac first."
    "touch_id_required" -> "Confirm Touch ID on your Mac, then try again."
    "secure_input_active" -> "A secure field is active on your Mac. Try again in a moment."
    "unknown_channel", "encryption_required" -> "This phone and your Mac need to pair again to turn on encryption."
    "unpaired_device", "device_revoked" -> "This phone isn't paired with the Mac anymore. Pair it again."
    "auth_locked" -> "Too many wrong tries. Wait a minute, then try again."
    "rate_limited" -> "Too many requests. Wait a minute, then try again."
    "rssi_too_low", "rssi_required" -> "Move closer to your Mac and try again."
    else -> "Couldn't unlock (${reason ?: "unknown"}). Try again."
}

internal data class ScannedMac(
    val device: BluetoothDevice,
    val name: String,
    val address: String,
    val rssi: Int? = null
)

private fun loadRememberedPairedMacs(prefs: SharedPreferences): List<PairedMacRecord> {
    val stored = PairedMacStoreCodec.decodeList(prefs.getString("paired_macs_json", null))
    if (stored.isNotEmpty()) return stored
    val legacyId = prefs.getString("paired_mac_id", null)?.trim().orEmpty()
    val legacyAddr = prefs.getString("paired_mac_address", null)?.trim().orEmpty()
    val legacyName = prefs.getString("paired_mac_name", "MacBioUnlock") ?: "MacBioUnlock"
    return if (legacyId.isNotEmpty() && BluetoothAdapter.checkBluetoothAddress(legacyAddr)) {
        listOf(PairedMacRecord(macId = legacyId, name = legacyName, address = legacyAddr))
    } else emptyList()
}

private fun persistActiveAndListPrefs(
    prefs: SharedPreferences,
    list: List<PairedMacRecord>,
    active: PairedMacRecord?
) {
    val editor = prefs.edit().putString("paired_macs_json", PairedMacStoreCodec.encodeList(list))
    if (active != null) {
        editor.putString("paired_mac_id", active.macId)
            .putString("paired_mac_address", active.address)
            .putString("paired_mac_name", active.name)
    } else {
        editor.remove("paired_mac_id")
            .remove("paired_mac_address")
            .remove("paired_mac_name")
    }
    editor.apply()
}

@Composable
internal fun MacBioUnlockScreen(
    onActiveLookChanged: (MacLook?) -> Unit = {},
    deviceId: String,
    bleClient: BleUnlockClient,
    debugSoftwareSigner: DebugSoftwareKeySigner? = null,
    initialKeyInvalidatedMessage: String? = null,
    onTriggerBiometricSign: (
        ChallengeMessage,
        measuredRssi: Int?,
        keyManager: BiometricKeyManager,
        useDebugSoftwareKey: Boolean,
        onSigned: (String) -> Unit,
        onStatusUpdate: (String) -> Unit,
        onKeyInvalidated: (String) -> Unit,
        onError: (String) -> Unit
    ) -> Unit
) {
    val context = LocalContext.current
    @Suppress("DEPRECATION")
    val lifecycleOwner = LocalLifecycleOwner.current
    val scannedMacs = remember { mutableStateListOf<ScannedMac>() }
    val macPrefs = remember { context.getSharedPreferences("macbio_prefs", Context.MODE_PRIVATE) }

    var pairedMacs by remember { mutableStateOf(loadRememberedPairedMacs(macPrefs)) }
    val initialActiveRecord = remember {
        val activeId = macPrefs.getString("paired_mac_id", null)
        pairedMacs.firstOrNull { it.macId == activeId } ?: pairedMacs.firstOrNull()
    }

    fun resolveBluetoothDevice(address: String, name: String): ScannedMac? {
        if (!BluetoothAdapter.checkBluetoothAddress(address)) return null
        return (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
            ?.getRemoteDevice(address)?.let { ScannedMac(it, name, address) }
    }

    var pinnedMacId by rememberSaveable { mutableStateOf(initialActiveRecord?.macId) }
    val activeLook = pairedMacs.firstOrNull { it.macId == pinnedMacId }?.look
    LaunchedEffect(activeLook) { onActiveLookChanged(activeLook) }

    // The Mac's own picture of itself: fetched once over Bluetooth after a pairing / successful unlock, then kept locally.
    var pictureVersion by remember { mutableStateOf(0) }
    fun iconFile(id: String) = java.io.File(context.filesDir, "mac_icon_${id.filter { it.isLetterOrDigit() }}.png")
    DisposableEffect(bleClient) {
        bleClient.iconPolicy = { look -> look.iconId?.let { !iconFile(it).exists() } == true }
        bleClient.onIconReceived = { id, png ->
            runCatching { iconFile(id).writeBytes(png) }
            pictureVersion++
        }
        onDispose { bleClient.iconPolicy = null; bleClient.onIconReceived = null }
    }
    val macPicture by produceState<androidx.compose.ui.graphics.ImageBitmap?>(null, activeLook?.iconId, pictureVersion) {
        value = activeLook?.iconId?.let { id ->
            withContext(kotlinx.coroutines.Dispatchers.IO) {
                runCatching {
                    iconFile(id).takeIf { it.exists() }?.let {
                        android.graphics.BitmapFactory.decodeFile(it.path)?.asImageBitmap()
                    }
                }.getOrNull()
            }
        }
    }
    var selectedMac by remember {
        mutableStateOf(
            initialActiveRecord?.let { resolveBluetoothDevice(it.address, it.name) }
        )
    }
    var pairingCode by rememberSaveable { mutableStateOf("") }
    var minRssiThreshold by rememberSaveable {
        mutableIntStateOf(macPrefs.getInt("min_rssi_dbm", ProtocolCodec.DEFAULT_MIN_RSSI))
    }
    var requireRssi by rememberSaveable {
        mutableStateOf(macPrefs.getBoolean("require_rssi", true))
    }
    var useDebugSoftwareKey by rememberSaveable { mutableStateOf(false) }

    val activeKeyManager = remember(pinnedMacId) {
        BiometricKeyManager(keyAlias = BiometricKeyManager.aliasForMac(pinnedMacId))
    }
    var keyStatus by remember(activeKeyManager) {
        mutableStateOf(activeKeyManager.inspectKeyHardwareStatus())
    }

    var flowState by remember { mutableStateOf(bleClient.currentState()) }
    var flowDetail by remember { mutableStateOf("Idle") }
    var keyInvalidatedDialogMessage by rememberSaveable { mutableStateOf(initialKeyInvalidatedMessage) }

    var statusText by rememberSaveable {
        mutableStateOf(
            if (selectedMac != null && !pinnedMacId.isNullOrBlank()) {
                "Paired Mac remembered (macId=$pinnedMacId). Tap Unlock Mac."
            } else {
                "Ready. Find your Mac to get started."
            }
        )
    }
    var isScanning by remember { mutableStateOf(false) }
    var pendingPermissionAction by remember { mutableStateOf<(() -> Unit)?>(null) }

    val requiredPermissions = remember {
        BlePermissionHelper.requiredPermissions(Build.VERSION.SDK_INT)
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val allGranted = BlePermissionHelper.evaluateGrantResult(
            grants = grants,
            sdkInt = Build.VERSION.SDK_INT,
            checkPermission = { perm ->
                ContextCompat.checkSelfPermission(context, perm) ==
                    android.content.pm.PackageManager.PERMISSION_GRANTED
            }
        )
        val pending = pendingPermissionAction
        pendingPermissionAction = null
        if (allGranted) {
            pending?.invoke()
        } else {
            statusText = "Bluetooth permissions are required to scan and connect."
        }
    }

    DisposableEffect(bleClient) {
        bleClient.setOnStateChangedListener { state, detail ->
            flowState = state
            flowDetail = detail
            if (state != BleFlowState.SCANNING) {
                isScanning = false
            }
        }
        onDispose {
            bleClient.setOnStateChangedListener(null)
            bleClient.stopScan()
        }
    }

    // Background-safe lifecycle cleanup: stop BLE scanning and release transient GATT connections on ON_STOP.
    DisposableEffect(lifecycleOwner, bleClient) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                isScanning = false
                bleClient.onAppBackgrounded()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    fun ensurePermissionsAndRun(action: () -> Unit) {
        if (!BlePermissionHelper.hasAllRequiredPermissions(context, Build.VERSION.SDK_INT)) {
            pendingPermissionAction = action
            permissionLauncher.launch(requiredPermissions)
        } else {
            action()
        }
    }

    fun forgetActiveMac(clearSelectedTarget: Boolean, customMessage: String? = null) {
        bleClient.disconnect()
        val targetId = pinnedMacId
        if (!targetId.isNullOrBlank()) {
            BiometricKeyManager(BiometricKeyManager.aliasForMac(targetId)).deleteKeyPair()
            AndroidChannelKeys(context).delete(targetId)
            val updated = PairedMacStoreCodec.removeByMacId(pairedMacs, targetId)
            pairedMacs = updated
            val fallbackNext = updated.firstOrNull()
            pinnedMacId = fallbackNext?.macId
            if (clearSelectedTarget) {
                selectedMac = fallbackNext?.let { resolveBluetoothDevice(it.address, it.name) }
            }
            persistActiveAndListPrefs(macPrefs, updated, fallbackNext)
            keyStatus = BiometricKeyManager(BiometricKeyManager.aliasForMac(fallbackNext?.macId)).inspectKeyHardwareStatus()
        } else {
            BiometricKeyManager().deleteKeyPair()
            persistActiveAndListPrefs(macPrefs, pairedMacs, null)
            if (clearSelectedTarget) {
                selectedMac = null
            }
            keyStatus = BiometricKeyManager().inspectKeyHardwareStatus()
        }
        pairingCode = ""
        statusText = customMessage ?: "Cleared pinned Mac. Enter a 6-digit code to pair."
    }

    if (keyInvalidatedDialogMessage != null) {
        AlertDialog(
            modifier = Modifier.testTag("keyInvalidatedDialog"),
            onDismissRequest = { keyInvalidatedDialogMessage = null },
            title = { Text("Biometric Key Invalidated") },
            text = { Text(keyInvalidatedDialogMessage ?: "") },
            confirmButton = {
                Button(
                    modifier = Modifier.testTag("repairConfirmButton"),
                    onClick = {
                        keyInvalidatedDialogMessage = null
                        forgetActiveMac(
                            clearSelectedTarget = false,
                            customMessage = "Key invalidated by new biometric enrollment. Enter 6-digit pairing code from Mac and tap Pair Mac."
                        )
                    }
                ) {
                    Text("Re-Pair Now")
                }
            },
            dismissButton = {
                TextButton(onClick = { keyInvalidatedDialogMessage = null }) {
                    Text("Dismiss")
                }
            }
        )
    }

    val isBusy = flowState in setOf(
        BleFlowState.SCANNING,
        BleFlowState.CONNECTING,
        BleFlowState.CONNECTED,
        BleFlowState.PAIRING,
        BleFlowState.MEASURING_RSSI,
        BleFlowState.AWAITING_BIOMETRIC,
        BleFlowState.SENDING_AUTH,
        BleFlowState.RETRYING
    )

    var showSettings by rememberSaveable { mutableStateOf(false) }
    // 0 none, 1 unlocked, 2 Mac already unlocked, 3 could not unlock — drives the Unlock screen and auto-resets.
    var outcome by remember { mutableStateOf(0) }

    val startScan: () -> Unit = startScan@{
                        ensurePermissionsAndRun {
                            scannedMacs.clear()
                            isScanning = true
                            statusText = "Looking for your Mac…"
                            bleClient.startScan(
                                onDeviceFound = { device, name, rssi ->
                                    val addr = device.address ?: return@startScan
                                    val existingIdx = scannedMacs.indexOfFirst { it.address == addr }
                                    if (existingIdx == -1) {
                                        scannedMacs.add(ScannedMac(device, name, addr, rssi))
                                    } else {
                                        scannedMacs[existingIdx] = scannedMacs[existingIdx].copy(name = name, rssi = rssi)
                                    }
                                },
                                onScanError = { err ->
                                    isScanning = false
                                    statusText = err
                                },
                                onScanTimeout = {
                                    isScanning = false
                                    statusText = if (scannedMacs.isEmpty()) {
                                        "Scan timed out (20s). Make sure Fingo is open on your Mac."
                                    } else {
                                        "Scan finished (${scannedMacs.size} found)."
                                    }
                                }
                            )
                        }
    }
    val doPair: () -> Unit = doPair@{
                        val target = selectedMac ?: return@doPair
                        val codeSnapshot = pairingCode
                        ensurePermissionsAndRun {
                            try {
                                statusText = "Pairing v2 (ECDH+HMAC) with ${target.name}..."
                                bleClient.pairMac(
                                    device = target.device,
                                    deviceId = deviceId,
                                    pairingCode = codeSnapshot,
                                    deviceName = friendlyPhoneName(context),
                                    identityKeyProvider = { challengeBytes, macIdForKey ->
                                        if (useDebugSoftwareKey && BuildConfig.DEBUG && debugSoftwareSigner != null) {
                                            debugSoftwareSigner.getPublicKeyX963Base64() to "SOFTWARE_DEBUG"
                                        } else {
                                            val mgr = BiometricKeyManager(keyAlias = BiometricKeyManager.aliasForMac(macIdForKey))
                                            val pub = mgr.getPublicKeyX963Base64(
                                                attestationChallenge = challengeBytes,
                                                forceRegenerate = true
                                            )
                                            val st = mgr.inspectKeyHardwareStatus(challengeBytes)
                                            keyStatus = st
                                            pub to st.summary
                                        }
                                    },
                                    onResult = { ack ->
                                        pairingCode = ""
                                        if (ack.status == "PAIRED") {
                                            val rec = PairedMacRecord(
                                                macId = ack.macId,
                                                name = target.name,
                                                address = target.address,
                                                lastUnlockedEpoch = System.currentTimeMillis() / 1000L,
                                                look = ack.mac
                                            )
                                            val updated = PairedMacStoreCodec.upsert(pairedMacs, rec)
                                            pairedMacs = updated
                                            pinnedMacId = ack.macId
                                            persistActiveAndListPrefs(macPrefs, updated, rec)
                                            statusText = "Pair result: PAIRED (macId=${ack.macId}, proof verified)"
                                        } else {
                                            statusText = "Pair result: ${ack.status} (${ack.reason ?: "denied"})"
                                        }
                                    },
                                    onError = { err ->
                                        statusText = "Pairing failed: $err"
                                    }
                                )
                            } catch (e: Exception) {
                                statusText = "Key generation failed: ${e.message}"
                            }
                        }
    }
    val doUnlock: () -> Unit = doUnlock@{
                        if (BuildConfig.DEBUG && macPrefs.getBoolean("demo", false)) { // scripted walkthrough for docs; debug builds only
                            val h = android.os.Handler(android.os.Looper.getMainLooper())
                            outcome = 0; flowState = BleFlowState.CONNECTING; statusText = "Requesting challenge..."
                            h.postDelayed({ flowState = BleFlowState.AWAITING_BIOMETRIC }, 1800)
                            h.postDelayed({ flowState = BleFlowState.SENDING_AUTH }, 4200)
                            h.postDelayed({ flowState = BleFlowState.UNLOCKED; outcome = 1; statusText = "Unlock result: UNLOCKED (ok)" }, 5200)
                            return@doUnlock
                        }
                        val target = selectedMac ?: return@doUnlock
                        val expectedMacId = pinnedMacId
                        if (expectedMacId.isNullOrBlank()) {
                            statusText = "No paired Mac pinned. Pair first."
                            return@doUnlock
                        }
                        ensurePermissionsAndRun {
                            outcome = 0
                            statusText = "Requesting challenge from ${target.name}..."
                            val unlockKeyManager = BiometricKeyManager(keyAlias = BiometricKeyManager.aliasForMac(expectedMacId))
                            bleClient.requestChallenge(
                                device = target.device,
                                expectedMacId = expectedMacId,
                                onChallenge = { challenge, measuredRssi ->
                                    when (
                                        val check = ChallengeSecurityValidator.validateBeforeSigning(
                                            challenge = challenge,
                                            pinnedMacId = expectedMacId,
                                            measuredRssi = measuredRssi,
                                            minRssiThreshold = minRssiThreshold,
                                            requireRssi = requireRssi
                                        )
                                    ) {
                                        is ChallengeValidationResult.Rejected -> {
                                            Log.w("MacBio", "Challenge rejected pre-biometric: ${check.reason}")
                                            statusText = check.reason
                                            bleClient.disconnect()
                                            return@requestChallenge
                                        }
                                        is ChallengeValidationResult.Valid -> Unit
                                    }

                                    val rssiLabel = measuredRssi?.let { "RSSI $it dBm, " } ?: ""
                                    statusText = "Challenge verified (${rssiLabel}waiting for fingerprint)..."
                                    onTriggerBiometricSign(
                                        challenge,
                                        measuredRssi,
                                        unlockKeyManager,
                                        useDebugSoftwareKey,
                                        { sigB64 ->
                                            val prefix = if (useDebugSoftwareKey && BuildConfig.DEBUG) "[DEBUG SOFTWARE KEY] " else ""
                                            statusText = "${prefix}Signed challenge. Sending AUTH_RESP..."
                                            bleClient.submitAuthResponse(
                                                AuthResponse(
                                                    deviceId = deviceId,
                                                    nonceB64 = challenge.nonceB64,
                                                    timestamp = challenge.timestamp,
                                                    signatureDerB64 = sigB64,
                                                    rssi = measuredRssi
                                                )
                                            )
                                        },
                                        { retryStatus ->
                                            statusText = retryStatus
                                        },
                                        { invalidatedMsg ->
                                            bleClient.disconnect()
                                            keyStatus = unlockKeyManager.inspectKeyHardwareStatus()
                                            keyInvalidatedDialogMessage = invalidatedMsg
                                            statusText = invalidatedMsg
                                        },
                                        { err ->
                                            statusText = err
                                            bleClient.disconnect()
                                        }
                                    )
                                },
                                onStatus = { authStatus ->
                                    val prefix = if (useDebugSoftwareKey && BuildConfig.DEBUG) "[DEBUG SOFTWARE KEY] " else ""
                                    val isRevokedOrUnpaired = authStatus.errorCode == ProtocolCodec.ERR_DEVICE_REVOKED ||
                                        authStatus.errorCode == ProtocolCodec.ERR_DEVICE_UNPAIRED ||
                                        authStatus.reason == "device_revoked" ||
                                        authStatus.reason == "unpaired_device"
                                    if (authStatus.status == "DENIED" && isRevokedOrUnpaired) {
                                        forgetActiveMac(
                                            clearSelectedTarget = false,
                                            customMessage = "${prefix}This Mac revoked or does not recognize this phone (${authStatus.reason}). Enter a 6-digit code and tap Pair Mac to re-pair."
                                        )
                                    } else {
                                        if (authStatus.status == "UNLOCKED") {
                                            val updated = pairedMacs.map { rec ->
                                                if (rec.macId == expectedMacId) {
                                                    rec.copy(lastUnlockedEpoch = System.currentTimeMillis() / 1000L, look = authStatus.mac ?: rec.look)
                                                } else rec
                                            }
                                            pairedMacs = updated
                                            val activeRec = updated.firstOrNull { it.macId == expectedMacId }
                                            persistActiveAndListPrefs(macPrefs, updated, activeRec)
                                        }
                                        if (authStatus.status == "UNLOCKED") {
                                            outcome = 1
                                            statusText = "${prefix}Unlock result: UNLOCKED (${authStatus.reason})"
                                        } else if (authStatus.reason == "mac_already_unlocked") {
                                            outcome = 2
                                            statusText = "Your Mac is already unlocked."
                                        } else {
                                            outcome = 3
                                            statusText = friendlyDenied(authStatus.reason)
                                        }
                                    }
                                },
                                onError = { err ->
                                    outcome = 3
                                    statusText = "Unlock error: $err"
                                }
                            )
                        }
    }

    val unlockedNow = outcome == 1 || statusText.startsWith("Unlock result: UNLOCKED") || statusText.contains("UNLOCKED (ok)")
    val haptic = LocalHapticFeedback.current
    LaunchedEffect(unlockedNow) { if (unlockedNow) haptic.performHapticFeedback(HapticFeedbackType.LongPress) }

    val paired = !pinnedMacId.isNullOrBlank()
    val pairedName = pairedMacs.firstOrNull { it.macId == pinnedMacId }?.name?.takeIf { it != "MacBioUnlock" && it != "Fingo" } ?: "your Mac"
    val awaitingTouch = flowState == BleFlowState.AWAITING_BIOMETRIC
    val alreadyUnlocked = outcome == 2
    val failed = !isBusy && !unlockedNow && !alreadyUnlocked && (
        outcome == 3 || statusText.contains("DENIED") || statusText.startsWith("Unlock error") ||
            statusText.contains("rejected", true) || statusText.contains("failed", true) ||
            statusText.contains("too weak", true) || statusText.contains("revoked", true))
    val headline = when {
        unlockedNow -> "Unlocked"
        alreadyUnlocked -> "Already unlocked"
        awaitingTouch -> "Touch the sensor"
        isBusy -> "Connecting…"
        failed -> "Couldn't unlock"
        else -> "Ready"
    }
    val heroOn = if (unlockedNow || failed) Color.White else MaterialTheme.colorScheme.onPrimary
    val macTitle = activeLook?.name ?: pairedName
    val macSubtitle = listOfNotNull(
        MacPalettes.displayName(activeLook?.color).ifBlank { null }, activeLook?.chip?.removePrefix("Apple ")
    ).joinToString(" · ")
    val heroColor = when {
        unlockedNow -> if (isSystemInDarkTheme()) Apple.green else AppleLight.green
        failed -> MaterialTheme.colorScheme.error
        else -> MaterialTheme.colorScheme.primary
    }

    // Return to a clean "Ready" after every attempt so the next unlock always starts fresh.
    LaunchedEffect(unlockedNow, alreadyUnlocked, failed, statusText) {
        if (paired && (unlockedNow || alreadyUnlocked || failed)) {
            kotlinx.coroutines.delay(if (unlockedNow) 3000L else 8000L)
            outcome = 0
            statusText = "Ready."
        }
    }

    if (showSettings) {
        AlertDialog(
            onDismissRequest = { showSettings = false },
            containerColor = MaterialTheme.colorScheme.surface,
            shape = continuousShape(SheetRadius),
            title = { Text("Settings") },
            text = {
                var showAdvanced by remember { mutableStateOf(false) }
                val presets = listOf("Next to Mac" to -60, "Nearby" to -70, "In the room" to -80, "Any distance" to 0)
                val selectedPreset = if (!requireRssi) 0 else listOf(-60, -70, -80).minByOrNull { kotlin.math.abs(it - minRssiThreshold) } ?: -70
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    if (paired) {
                        Column {
                            Text(macTitle, style = MaterialTheme.typography.titleMedium)
                            if (macSubtitle.isNotEmpty()) {
                                Text(macSubtitle, style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                    if (pairedMacs.size > 1) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Paired Macs (${pairedMacs.size}):", style = MaterialTheme.typography.labelMedium)
                            pairedMacs.forEach { rec ->
                                val active = rec.macId == pinnedMacId
                                OutlinedButton(
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = androidx.compose.material3.ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.onSurface),
                                    onClick = {
                                        pinnedMacId = rec.macId
                                        selectedMac = resolveBluetoothDevice(rec.address, rec.name) ?: selectedMac
                                        persistActiveAndListPrefs(macPrefs, pairedMacs, rec)
                                        statusText = "Switched active Mac to ${rec.name}."
                                    }
                                ) { Text(if (active) "✓ ${rec.name.take(24)}" else rec.name.take(24)) }
                            }
                        }
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Unlock when my phone is", style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        presets.chunked(2).forEach { row ->
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                row.forEach { (label, value) ->
                                    androidx.compose.material3.FilterChip(
                                        modifier = Modifier.weight(1f),
                                        selected = selectedPreset == value,
                                        onClick = {
                                            if (value == 0) {
                                                requireRssi = false
                                                macPrefs.edit().putBoolean("require_rssi", false).apply()
                                            } else {
                                                requireRssi = true
                                                minRssiThreshold = value
                                                macPrefs.edit().putBoolean("require_rssi", true).putInt("min_rssi_dbm", value).apply()
                                            }
                                        },
                                        label = { Text(label, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center) }
                                    )
                                }
                            }
                        }
                    }
                    if (paired) {
                        OutlinedButton(
                            modifier = Modifier.fillMaxWidth().height(50.dp).testTag("repairButton"),
                            shape = CircleShape,
                            colors = androidx.compose.material3.ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.onSurface),
                            onClick = {
                                showSettings = false
                                forgetActiveMac(clearSelectedTarget = false,
                                    customMessage = "Ready to re-pair. Enter the 6-digit code from your Mac.")
                            }
                        ) { Text("Pair again") }
                        OutlinedButton(
                            modifier = Modifier.fillMaxWidth().height(50.dp).testTag("forgetMacButton"),
                            shape = CircleShape,
                            onClick = {
                                showSettings = false
                                forgetActiveMac(clearSelectedTarget = true)
                            },
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.error)
                        ) { Text("Forget this Mac", color = MaterialTheme.colorScheme.error) }
                    }
                    TextButton(onClick = { showAdvanced = !showAdvanced }, modifier = Modifier.testTag("advancedToggle"),
                        colors = androidx.compose.material3.ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.onSurfaceVariant)) {
                        Text(if (showAdvanced) "Hide advanced" else "Advanced")
                    }
                    if (showAdvanced) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = "Pinned Mac ID: ${pinnedMacId ?: "none"}",
                                modifier = Modifier.testTag("pinnedMacText"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = if (useDebugSoftwareKey && BuildConfig.DEBUG) {
                                    "Key: DEBUG SOFTWARE KEY (INSECURE - TEST ONLY)"
                                } else {
                                    "Key: ${keyStatus.backing} | Attested=${keyStatus.isAttested} | BioInvalidates=${keyStatus.invalidatesOnBiometricChange}"
                                },
                                modifier = Modifier.testTag("keySecurityText"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text("Phone ID: $deviceId", style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                            if (BuildConfig.DEBUG && debugSoftwareSigner != null) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text("DEBUG ONLY: software key (no fingerprint)",
                                        modifier = Modifier.weight(1f),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.error)
                                    Switch(
                                        modifier = Modifier.testTag("debugSoftwareKeySwitch"),
                                        checked = useDebugSoftwareKey,
                                        onCheckedChange = { useDebugSoftwareKey = it }
                                    )
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showSettings = false },
                colors = androidx.compose.material3.ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.onSurface)) { Text("Done") } }
        )
    }

    Scaffold(containerColor = MaterialTheme.colorScheme.background, contentColor = MaterialTheme.colorScheme.onBackground) { innerPadding ->
        Box(Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 20.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(stringResource(R.string.app_name), style = MaterialTheme.typography.displayLarge,
                    modifier = Modifier.semantics { heading() })
                IconButton(
                    onClick = { showSettings = true },
                    modifier = Modifier.size(48.dp).testTag("settingsButton")
                ) { Icon(Icons.Default.Settings, contentDescription = "Settings") }
            }
            if (isBusy) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth().padding(top = 4.dp))
            }

            if (paired) {
                // ───────── Unlock screen ─────────
                Column(
                    modifier = Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    MacBubble(activeLook, macPicture)
                    Spacer(Modifier.height(10.dp))
                    Text(macTitle, style = MaterialTheme.typography.titleMedium)
                    if (macSubtitle.isNotEmpty()) {
                        Text(macSubtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Spacer(Modifier.height(20.dp))
                    val reduceMotion = remember {
                        android.provider.Settings.Global.getFloat(
                            context.contentResolver, android.provider.Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
                    }
                    val pulse by rememberInfiniteTransition(label = "pulse").animateFloat(
                        initialValue = 1f, targetValue = 1.07f,
                        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse), label = "pulseScale"
                    )
                    Box(
                        modifier = Modifier
                            .size(244.dp)
                            .scale(if (isBusy && !reduceMotion) pulse else 1f)
                            .background(heroColor.copy(alpha = 0.14f), CircleShape),
                        contentAlignment = Alignment.Center
                    ) {
                        Box(
                            modifier = Modifier
                                .size(176.dp)
                                .clip(CircleShape)
                                .border(1.dp, Color.White.copy(alpha = 0.14f), CircleShape)
                                .background(heroColor)
                                .clickable(
                                    enabled = selectedMac != null && !isBusy,
                                    role = Role.Button,
                                    onClickLabel = "Unlock $pairedName"
                                ) { doUnlock() }
                                .semantics {
                                    contentDescription = "Unlock $pairedName"
                                    stateDescription = headline
                                }
                                .testTag("unlockButton"),
                            contentAlignment = Alignment.Center
                        ) {
                            if (unlockedNow || alreadyUnlocked || failed) {
                                Icon(
                                    imageVector = if (unlockedNow || alreadyUnlocked) Icons.Default.Check else Icons.Default.Warning,
                                    contentDescription = null,
                                    tint = Color.White,
                                    modifier = Modifier.size(76.dp)
                                )
                            } else {
                                // Touch ID style: fingerprint inside a thin sensor ring.
                                Box(
                                    modifier = Modifier.size(128.dp)
                                        .border(2.dp, heroOn.copy(alpha = 0.5f), CircleShape),
                                    contentAlignment = Alignment.Center
                                ) {
                                    FingerprintGlyph(Modifier.size(84.dp), heroOn)
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(28.dp))
                    Text(headline, style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center,
                        modifier = Modifier.semantics { heading(); liveRegion = LiveRegionMode.Polite })
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = if (failed || alreadyUnlocked || awaitingTouch || isBusy) statusText else "Tap to unlock $pairedName.",
                        modifier = Modifier.testTag("statusText").semantics { liveRegion = LiveRegionMode.Polite },
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                }
            } else {
                // ───────── Setup screen ─────────
                Column(
                    modifier = Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Spacer(Modifier.height(8.dp))
                    Text("Pair with your Mac", style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold, modifier = Modifier.semantics { heading() })
                    Text(
                        "On your Mac, open Fingo in the menu bar and choose “Pair a phone”. Then find your Mac here and enter the code it shows.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            modifier = Modifier.weight(1f).height(50.dp).testTag("scanButton"),
                            shape = CircleShape,
                            onClick = { startScan() }
                        ) { Text(if (isScanning) "Searching…" else "Find my Mac") }
                        if (isScanning) {
                            OutlinedButton(
                                modifier = Modifier.height(50.dp).testTag("stopScanButton"),
                                shape = CircleShape,
                                onClick = {
                                    bleClient.stopScan()
                                    isScanning = false
                                    statusText = "Scan stopped."
                                }
                            ) { Text("Stop") }
                        }
                    }
                    Column(
                        modifier = Modifier.fillMaxWidth().testTag("deviceList"),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        scannedMacs.forEach { item ->
                            val isSelected = selectedMac?.address == item.address
                            Card(
                                modifier = Modifier.fillMaxWidth()
                                    .card(continuousShape(CardRadius), selected = isSelected)
                                    .semantics { stateDescription = if (isSelected) "Selected" else "Not selected" }
                                    .clickable(role = Role.Button, onClickLabel = "Select ${item.name}") {
                                    selectedMac = item
                                    bleClient.stopScan()
                                    isScanning = false
                                    val rssiLabel = item.rssi?.let { " | RSSI: $it dBm" } ?: ""
                                    statusText = "Selected ${item.name} (${item.address}$rssiLabel)"
                                },
                                colors = CardDefaults.cardColors(containerColor = Color.Transparent)
                            ) {
                                Row(
                                    modifier = Modifier.padding(14.dp).fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(item.name, style = MaterialTheme.typography.titleSmall)
                                    Text(item.rssi?.let { "$it dBm" } ?: "",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                    if (selectedMac != null) {
                        OutlinedTextField(
                            value = pairingCode,
                            onValueChange = { pairingCode = it.filter(Char::isDigit).take(6) },
                            label = { Text("6-digit code from your Mac") },
                            singleLine = true,
                            keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                                keyboardType = androidx.compose.ui.text.input.KeyboardType.NumberPassword),
                            modifier = Modifier.fillMaxWidth().testTag("pairingCodeInput")
                        )
                    }
                    Button(
                        modifier = Modifier.fillMaxWidth().height(50.dp).testTag("pairButton"),
                        shape = CircleShape,
                        enabled = selectedMac != null && pairingCode.length == 6 && !isBusy,
                        onClick = { doPair() }
                    ) { Text("Pair") }
                    Card(
                        modifier = Modifier.fillMaxWidth().card(continuousShape(CardRadius)).testTag("statusCard"),
                        colors = CardDefaults.cardColors(containerColor = Color.Transparent)
                    ) {
                        Text(
                            text = statusText,
                            modifier = Modifier.padding(14.dp).testTag("statusText")
                                .semantics { liveRegion = LiveRegionMode.Polite },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.height(16.dp))
                }
            }
        }
        }
    }
}

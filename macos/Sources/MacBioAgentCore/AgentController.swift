import Combine
import Foundation

@MainActor
public final class AgentController: ObservableObject {
    @Published public private(set) var macId: String = ""
    @Published public private(set) var isPairingActive: Bool = false
    @Published public private(set) var pairingCode: String?
    @Published public private(set) var pairingRemainingSeconds: Int = 0
    @Published public private(set) var pairingFailedAttempts: Int = 0
    @Published public private(set) var pairingLockedUntil: Date?

    @Published public private(set) var isAdvertising: Bool = false
    @Published public private(set) var isServiceRunning: Bool = false
    @Published public private(set) var bluetoothStateText: String = "Stopped"
    @Published public private(set) var bluetoothAuthState: BluetoothAuthorizationState = .notDetermined
    @Published public private(set) var connectedCentralCount: Int = 0

    @Published public private(set) var accessibilityGranted: Bool = false
    @Published public private(set) var secureInputEnabled: Bool = false
    @Published public private(set) var passwordConfigured: Bool = false
    @Published public private(set) var touchIDGateEnabled: Bool = false
    @Published public private(set) var auditChainValid: Bool = true
    @Published public private(set) var launchAgentInstalled: Bool = false

    /// Security default: always boot in dry-run mode until explicit user confirmation.
    @Published public private(set) var dryRun: Bool = true
    @Published public var rssiThreshold: Int = ProtocolConstants.defaultRSSIThreshold {
        didSet {
            let clamped = min(max(rssiThreshold, ProtocolConstants.minConfigurableRSSI), ProtocolConstants.maxConfigurableRSSI)
            if clamped != rssiThreshold {
                rssiThreshold = clamped
                return
            }
            verifier.rssiThreshold = clamped
        }
    }
    @Published public var requireRSSI: Bool = true {
        didSet {
            verifier.requireRSSI = requireRSSI
        }
    }

    @Published public private(set) var pairedDevices: [PairedDeviceMetadata] = []
    @Published public private(set) var logLines: [String] = []
    @Published public private(set) var auditEvents: [SecurityAuditEvent] = []
    @Published public private(set) var statusBanner: String? {
        didSet { if let b = statusBanner, b != oldValue { logSink.append("[banner] \(b)") } }
    }

    private static let maxLogLines = 250

    private let storage: KeyStorage
    private let auditLogger: SecurityAuditLogger
    private let auditURL: URL?
    private let verifier: PasskeyVerifier
    private let unlocker: ScreenUnlocking
    private let bleService: BLEPeripheralService
    private let logSink: AgentLogSink
    private var countdownTask: Task<Void, Never>?
    private let bluetoothAuthProvider: @Sendable () -> BluetoothAuthorizationState
    nonisolated(unsafe) private var lockObserverToken: NSObjectProtocol?
    nonisolated(unsafe) private var unlockObserverToken: NSObjectProtocol?

    public init(
        storage: KeyStorage = KeychainHelper(),
        auditLogger: SecurityAuditLogger? = nil,
        auditURL: URL? = SecurityAuditLogger.defaultAuditURL(),
        logURL: URL? = AgentLogSink.defaultLogURL(),
        mirrorToStdout: Bool = false,
        requireRSSIDefault: Bool = true,
        unlocker: ScreenUnlocking? = nil,
        bluetoothAuthProvider: @escaping @Sendable () -> BluetoothAuthorizationState = { BluetoothAuthorizationState.current() },
        nowProvider: @escaping @Sendable () -> Date = { Date() },
        uptimeProvider: (@Sendable () -> TimeInterval)? = { ProcessInfo.processInfo.systemUptime }
    ) throws {
        self.storage = storage
        self.auditURL = auditURL
        let resolvedAuditLogger = auditLogger ?? SecurityAuditLogger(fileURL: auditURL, nowProvider: nowProvider)
        self.auditLogger = resolvedAuditLogger
        self.requireRSSI = requireRSSIDefault
        self.bluetoothAuthProvider = bluetoothAuthProvider

        let verifier = try PasskeyVerifier(
            storage: storage,
            rssiThreshold: ProtocolConstants.defaultRSSIThreshold,
            requireRSSI: requireRSSIDefault,
            auditLogger: resolvedAuditLogger,
            nowProvider: nowProvider,
            uptimeProvider: uptimeProvider
        )
        self.verifier = verifier

        let resolvedUnlocker = unlocker ?? ScreenUnlocker(storage: storage)
        self.unlocker = resolvedUnlocker

        self.bleService = BLEPeripheralService(
            verifier: verifier,
            unlocker: resolvedUnlocker,
            dryRun: true
        )

        final class WeakBox: @unchecked Sendable {
            private let lock = NSLock()
            private weak var _controller: AgentController?
            func set(_ c: AgentController) { lock.lock(); _controller = c; lock.unlock() }
            func get() -> AgentController? { lock.lock(); defer { lock.unlock() }; return _controller }
        }
        let box = WeakBox()

        self.logSink = AgentLogSink(logURL: logURL, mirrorToStdout: mirrorToStdout) { line in
            Task { @MainActor in
                box.get()?.appendLogLine(line)
            }
        }
        self.macId = verifier.macId
        box.set(self)

        bleService.onLog = { [logSink] message in
            logSink.append(message)
        }
        bleService.onStateChange = { [weak self] in
            Task { @MainActor [weak self] in
                self?.refreshSystemAndBLEState()
            }
        }
        verifier.onPairingStateChanged = { [weak self] snapshot in
            Task { @MainActor [weak self] in
                self?.applyPairingSnapshot(snapshot)
            }
        }
        verifier.onPairedDevicesChanged = { [weak self] in
            Task { @MainActor [weak self] in
                self?.refreshPairedDevices()
                self?.refreshAuditEvents()
            }
        }

        let center = DistributedNotificationCenter.default()
        self.lockObserverToken = center.addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { _ in
            Task { @MainActor in
                box.get()?.tickHousekeeping()
            }
        }
        self.unlockObserverToken = center.addObserver(
            forName: Notification.Name("com.apple.screenIsUnlocked"),
            object: nil,
            queue: .main
        ) { _ in
            Task { @MainActor in
                box.get()?.refreshSystemAndBLEState()
            }
        }

        refreshAll()
    }

    deinit {
        countdownTask?.cancel()
        let center = DistributedNotificationCenter.default()
        if let lockObserverToken {
            center.removeObserver(lockObserverToken)
        }
        if let unlockObserverToken {
            center.removeObserver(unlockObserverToken)
        }
    }

    public func startBLE() {
        isServiceRunning = true
        bleService.start()
        startCountdownTimer()
        refreshSystemAndBLEState()
    }

    public func stopBLE() {
        countdownTask?.cancel()
        countdownTask = nil
        bleService.stop()
        isServiceRunning = false
        refreshSystemAndBLEState()
    }

    public func startPairing(ttlSeconds: TimeInterval = ProtocolConstants.defaultPairingTTLSeconds, fixedCode: String? = nil) {
        statusBanner = nil
        do {
            _ = try verifier.startPairing(ttlSeconds: ttlSeconds, fixedCode: fixedCode)
            applyPairingSnapshot(verifier.pairingStatus())
            startCountdownTimer()
            // Never log the 6-digit pairing code itself.
            logSink.append("Pairing mode enabled for \(Int(ttlSeconds))s.")
            refreshAuditEvents()
        } catch {
            statusBanner = error.localizedDescription
            logSink.append("Failed to start pairing: \(error.localizedDescription)")
            refreshAuditEvents()
        }
    }

    public func stopPairing() {
        verifier.stopPairing(reason: "user_stopped")
        applyPairingSnapshot(verifier.pairingStatus())
        refreshAuditEvents()
    }

    public func revokeDevice(_ deviceId: String) {
        statusBanner = nil
        do {
            try verifier.revokeDevice(deviceId)
            logSink.append("Revoked paired device '\(deviceId)'.")
            refreshPairedDevices()
            refreshAuditEvents()
        } catch {
            statusBanner = "Revoke failed: \(error.localizedDescription)"
        }
    }

    public func revokeAllDevices() {
        statusBanner = nil
        do {
            try verifier.revokeAllDevices()
            logSink.append("Revoked all paired devices.")
            refreshPairedDevices()
            refreshAuditEvents()
        } catch {
            statusBanner = "Revoke all failed: \(error.localizedDescription)"
        }
    }

    @discardableResult
    public func saveLoginPassword(_ password: String, requireTouchID: Bool) -> Bool {
        statusBanner = nil
        guard !password.isEmpty else {
            statusBanner = "Password cannot be empty."
            return false
        }
        do {
            try storage.saveLoginPassword(password)
            try storage.setTouchIDGateEnabled(requireTouchID)
            auditLogger.record(event: .configChanged, macId: macId, reason: "password_updated(touchIDGate=\(requireTouchID))")
            logSink.append("Stored Mac login password in Keychain (touchIDGate=\(requireTouchID)).")
            refreshSystemAndBLEState()
            refreshAuditEvents()
            return true
        } catch {
            statusBanner = "Failed to save password: \(error.localizedDescription)"
            return false
        }
    }

    @discardableResult
    public func clearLoginPassword() -> Bool {
        statusBanner = nil
        if case .failure(let err) = unlocker.verifyTouchIDGateIfRequired(reason: "Clear stored Mac login password") {
            statusBanner = err.localizedDescription
            return false
        }
        do {
            try storage.deleteLoginPassword()
            try storage.setTouchIDGateEnabled(false)
            _ = setDryRun(true)
            auditLogger.record(event: .configChanged, macId: macId, reason: "password_cleared")
            logSink.append("Cleared Mac login password from Keychain and reverted to Dry-Run.")
            refreshSystemAndBLEState()
            refreshAuditEvents()
            return true
        } catch {
            statusBanner = "Failed to clear password: \(error.localizedDescription)"
            return false
        }
    }

    /// Guarded transition between safe Dry-Run mode and Real CGEvent unlock mode.
    @discardableResult
    public func setDryRun(_ enableDryRun: Bool) -> Bool {
        statusBanner = nil
        if enableDryRun {
            dryRun = true
            bleService.dryRun = true
            auditLogger.record(event: .configChanged, macId: macId, reason: "mode=dry_run", dryRun: true)
            refreshAuditEvents()
            return true
        }

        refreshSystemAndBLEState()
        guard passwordConfigured else {
            statusBanner = "Cannot enable Real Unlock: no Mac login password in Keychain (`macbio-agent set-password`)."
            dryRun = true
            bleService.dryRun = true
            return false
        }
        guard accessibilityGranted else {
            statusBanner = "Cannot enable Real Unlock: grant Accessibility permission in System Settings first."
            dryRun = true
            bleService.dryRun = true
            return false
        }
        if case .failure(let err) = unlocker.verifyTouchIDGateIfRequired(reason: "Enable Real Mac Unlock mode") {
            statusBanner = err.localizedDescription
            dryRun = true
            bleService.dryRun = true
            return false
        }

        dryRun = false
        bleService.dryRun = false
        auditLogger.record(event: .configChanged, macId: macId, reason: "mode=real_unlock", dryRun: false)
        refreshAuditEvents()
        return true
    }

    @discardableResult
    public func setTouchIDGateEnabled(_ enabled: Bool) -> Bool {
        statusBanner = nil
        do {
            if !enabled {
                if case .failure(let err) = unlocker.verifyTouchIDGateIfRequired(reason: "Disable Touch ID gate for MacBioUnlock") {
                    statusBanner = err.localizedDescription
                    return false
                }
            }
            try storage.setTouchIDGateEnabled(enabled)
            touchIDGateEnabled = enabled
            auditLogger.record(event: .configChanged, macId: macId, reason: "touchid_gate=\(enabled)")
            refreshAuditEvents()
            return true
        } catch {
            statusBanner = "Failed to update Touch ID gate: \(error.localizedDescription)"
            return false
        }
    }

    /// Cosmetic Mac model/colour shared with the paired phone (display only).
    public func setMacInfo(_ info: MacDisplayInfo?, icon: Data? = nil) {
        if let icon {
            verifier.macIconProvider = { icon }
        } else {
            verifier.macIconProvider = nil
        }
        if let info {
            verifier.macInfoProvider = { info }
        } else {
            verifier.macInfoProvider = nil
        }
    }

    /// Dismiss a stale error message (e.g. when the popover is reopened).
    public func clearStatusBanner() { statusBanner = nil }

    public func requestAccessibilityPrompt() {
        accessibilityGranted = unlocker.isAccessibilityTrusted(prompt: true)
    }

    public func tickHousekeeping() {
        if verifier.isPairingActive() && unlocker.isScreenLocked() {
            verifier.stopPairing(reason: "screen_locked")
            logSink.append("Pairing mode cancelled automatically because Mac screen locked.")
        } else {
            _ = verifier.expirePairingIfNeeded()
        }
        applyPairingSnapshot(verifier.pairingStatus())
        refreshSystemAndBLEState()
        refreshAuditEvents()
    }

    public func refreshAll() {
        applyPairingSnapshot(verifier.pairingStatus())
        refreshSystemAndBLEState()
        refreshPairedDevices()
        refreshAuditEvents()
    }

    public func clearLogView() {
        logLines.removeAll()
    }

    public func simulateIncomingMessageForTesting(_ data: Data, rssi: Int? = nil) -> Data? {
        verifier.processIncomingData(data, rssi: rssi)
    }

    private func refreshSystemAndBLEState() {
        isAdvertising = bleService.isAdvertising
        bluetoothStateText = bleService.bluetoothStateText
        bluetoothAuthState = bluetoothAuthProvider()
        connectedCentralCount = bleService.connectedCentralCount
        accessibilityGranted = unlocker.isAccessibilityTrusted(prompt: false)
        secureInputEnabled = unlocker.isSecureInputEnabled()
        passwordConfigured = (try? storage.hasLoginPassword()) ?? false
        touchIDGateEnabled = (try? storage.isTouchIDGateEnabled()) ?? false
        let launchAgentPlist = NSHomeDirectory() + "/Library/LaunchAgents/com.macbiounlock.agent.plist"
        launchAgentInstalled = FileManager.default.fileExists(atPath: launchAgentPlist)
    }

    private func refreshPairedDevices() {
        pairedDevices = (try? storage.listPairedDeviceMetadata()) ?? []
    }

    private func refreshAuditEvents() {
        auditEvents = auditLogger.recentEvents(limit: 100)
        if let auditURL, FileManager.default.fileExists(atPath: auditURL.path) {
            auditChainValid = (try? SecurityAuditLogger.verifyChain(at: auditURL)) ?? false
        } else {
            auditChainValid = true
        }
    }

    private func applyPairingSnapshot(_ snapshot: PairingStatusSnapshot) {
        isPairingActive = snapshot.isActive
        pairingCode = snapshot.code
        pairingRemainingSeconds = snapshot.remainingSeconds
        pairingFailedAttempts = snapshot.failedAttempts
        pairingLockedUntil = snapshot.lockedUntil
    }

    private func appendLogLine(_ line: String) {
        logLines.append(line)
        if logLines.count > Self.maxLogLines {
            logLines.removeFirst(logLines.count - Self.maxLogLines)
        }
        refreshAuditEvents()
    }

    private func startCountdownTimer() {
        guard countdownTask == nil else { return }
        countdownTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled else { break }
                self?.tickHousekeeping()
            }
        }
    }
}

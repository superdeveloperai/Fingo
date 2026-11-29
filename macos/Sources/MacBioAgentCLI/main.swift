import ApplicationServices
import Darwin
import Foundation
import MacBioAgentCore

private func printUsage() {
    print("""
    Usage: macbio-agent <command> [options]

    Commands:
      pair [--min-rssi <dBm>] [--allow-missing-rssi]
                          Display a 6-digit pairing code (180s TTL) and accept Pairing v2 ECDH+HMAC requests
      serve [--dry-run] [--real-unlock] [--min-rssi <dBm>] [--allow-missing-rssi]
                          Start BLE GATT server for biometric unlock (dry-run by default)
      set-password [--require-touch-id]
                          Store Mac login password in Keychain (with ACL; optional Touch ID gate)
      clear-password      Delete stored Mac login password from Keychain
      revoke [deviceId]   Revoke paired device(s) and integrity records from Keychain
      status              Show macId, paired devices, Keychain, Touch ID gate, Secure Input & Accessibility status
      audit [--limit N]   Verify hash chain and display recent security audit events from ~/Library/Logs/MacBioUnlock/audit.log
    """)
}

private func parseIntArg(_ flag: String, in args: [String]) -> Int? {
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else {
        return nil
    }
    return Int(args[idx + 1])
}

private func runServe(
    dryRun: Bool,
    pairingMode: Bool,
    minRSSI: Int,
    requireRSSI: Bool
) throws {
    let storage = KeychainHelper()
    let auditURL = SecurityAuditLogger.defaultAuditURL()
    let auditLogger = SecurityAuditLogger(fileURL: auditURL)
    let unlocker = ScreenUnlocker(storage: storage)

    if !dryRun {
        guard unlocker.isAccessibilityTrusted(prompt: false) else {
            fputs("Refusing real unlock: Accessibility permission is missing.\n", stderr)
            exit(1)
        }
        guard (try storage.hasLoginPassword()) else {
            fputs("Refusing real unlock: No Mac login password configured (`macbio-agent set-password`).\n", stderr)
            exit(1)
        }
        if case .failure(let err) = unlocker.verifyTouchIDGateIfRequired(reason: "Start MacBioAgent in real unlock mode") {
            fputs("Refusing real unlock: \(err.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    let verifier = try PasskeyVerifier(
        storage: storage,
        rssiThreshold: minRSSI,
        requireRSSI: requireRSSI,
        auditLogger: auditLogger,
        uptimeProvider: { ProcessInfo.processInfo.systemUptime }
    )

    if pairingMode {
        let code = try verifier.startPairing(ttlSeconds: ProtocolConstants.defaultPairingTTLSeconds)
        // Display pairing code only on local interactive stdout; NEVER write to log files.
        print("========================================")
        print("Pairing mode active for \(Int(ProtocolConstants.defaultPairingTTLSeconds)) seconds (Pairing v2 ECDH+HMAC).")
        print("6-Digit Pairing Code: \(code)")
        print("Mac ID: \(verifier.macId)")
        print("========================================")
        fflush(stdout)
    }

    let ble = BLEPeripheralService(verifier: verifier, unlocker: unlocker, dryRun: dryRun)
    let logSink = AgentLogSink(logURL: AgentLogSink.defaultLogURL(), mirrorToStdout: true)
    ble.onLog = { message in
        logSink.append(message)
    }
    verifier.onPairedDevicesChanged = {
        let count = (try? storage.listPairedDeviceIds().count) ?? 0
        logSink.append("Paired devices updated (count=\(count)).")
    }
    ble.start()

    signal(SIGINT, SIG_IGN)
    signal(SIGTERM, SIG_IGN)

    let sigintSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
    sigintSource.setEventHandler {
        print("\nShutting down...")
        verifier.stopPairing(reason: "shutdown")
        ble.stop()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            exit(0)
        }
    }
    sigintSource.resume()

    let sigtermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
    sigtermSource.setEventHandler {
        print("\nShutting down...")
        verifier.stopPairing(reason: "shutdown")
        ble.stop()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            exit(0)
        }
    }
    sigtermSource.resume()

    withExtendedLifetime((sigintSource, sigtermSource)) {
        RunLoop.main.run()
    }
}

private func runSetPassword(requireTouchID: Bool) throws {
    let storage = KeychainHelper()
    guard let cPassword = getpass("Enter Mac login password to store in Keychain: ") else {
        fputs("Failed to read password.\n", stderr)
        exit(1)
    }
    let len = strlen(cPassword)
    let password = String(cString: cPassword)
    memset(cPassword, 0, len)
    guard !password.isEmpty else {
        fputs("Password cannot be empty.\n", stderr)
        exit(1)
    }
    guard LoginPasswordCheck.verify(password) else {
        fputs("That is not this Mac's current login password. Nothing was saved.\n", stderr)
        exit(1)
    }
    try storage.saveLoginPassword(password)
    try storage.setTouchIDGateEnabled(requireTouchID)
    let macId = try storage.getOrCreateMacId()
    SecurityAuditLogger(fileURL: SecurityAuditLogger.defaultAuditURL()).record(
        event: .configChanged,
        macId: macId,
        reason: "password_updated(touchIDGate=\(requireTouchID))"
    )
    print("Login password saved in macOS Keychain (touchIDGate=\(requireTouchID)).")
}

private func runClearPassword() throws {
    let storage = KeychainHelper()
    let unlocker = ScreenUnlocker(storage: storage)
    if case .failure(let err) = unlocker.verifyTouchIDGateIfRequired(reason: "Clear stored Mac login password") {
        fputs("Touch ID gate failed: \(err.localizedDescription)\n", stderr)
        exit(1)
    }
    try storage.deleteLoginPassword()
    try storage.setTouchIDGateEnabled(false)
    let macId = try storage.getOrCreateMacId()
    SecurityAuditLogger(fileURL: SecurityAuditLogger.defaultAuditURL()).record(
        event: .configChanged,
        macId: macId,
        reason: "password_cleared"
    )
    print("Login password removed from macOS Keychain.")
}

private func runRevoke(deviceId: String?) throws {
    let storage = KeychainHelper()
    let verifier = try PasskeyVerifier(
        storage: storage,
        auditLogger: SecurityAuditLogger(fileURL: SecurityAuditLogger.defaultAuditURL())
    )
    if let deviceId {
        try verifier.revokeDevice(deviceId)
        print("Revoked device '\(deviceId)'.")
    } else {
        try verifier.revokeAllDevices()
        print("Revoked all paired devices.")
    }
}

private func runStatus() throws {
    let look = MacModelDetector.detect()
    print("This Mac: \(look.name) (\(look.family)), colour: \(look.color) \(look.colorHex), chip: \(look.chip ?? "?")")
    let storage = KeychainHelper()
    let unlocker = ScreenUnlocker(storage: storage)
    let macId = try storage.getOrCreateMacId()
    let devices = try storage.listPairedDeviceMetadata()
    let hasPassword = try storage.hasLoginPassword()
    let touchIDGate = try storage.isTouchIDGateEnabled()
    let accessibilityTrusted = unlocker.isAccessibilityTrusted(prompt: false)
    let screenLocked = unlocker.isScreenLocked()
    let secureInput = unlocker.isSecureInputEnabled()
    let btAuth = BluetoothAuthorizationState.current()
    let launchAgentPath = NSHomeDirectory() + "/Library/LaunchAgents/com.macbiounlock.agent.plist"
    let launchAgentInstalled = FileManager.default.fileExists(atPath: launchAgentPath)

    print("Mac ID: \(macId)")
    if devices.isEmpty {
        print("Paired Devices (0): none")
    } else {
        let summary = devices.map { dev in
            let namePart = dev.deviceName.map { "(\($0)) " } ?? ""
            return "\(dev.deviceId) \(namePart)[fp:\(dev.keyFingerprint), attested:\(dev.attested)]"
        }.joined(separator: ", ")
        print("Paired Devices (\(devices.count)): \(summary)")
    }
    print("Keychain Login Password: \(hasPassword ? "configured" : "not set")")
    print("Touch ID Gate: \(touchIDGate ? "enabled" : "disabled")")
    print("Accessibility Permission: \(accessibilityTrusted ? "granted" : "missing")")
    print("Bluetooth Authorization: \(btAuth.rawValue)")
    print("Screen Locked: \(screenLocked)")
    print("Secure Input Active: \(secureInput)")
    print("User LaunchAgent Installed: \(launchAgentInstalled)")
}

private func runAudit(limit: Int) throws {
    let url = SecurityAuditLogger.defaultAuditURL()
    guard FileManager.default.fileExists(atPath: url.path) else {
        print("No audit log yet at \(url.path)")
        return
    }
    let validChain = try SecurityAuditLogger.verifyChain(at: url)
    print("Audit Log: \(url.path)")
    print("Audit Hash Chain: \(validChain ? "VALID" : "TAMPERED")")
    for idx in 1...ProtocolConstants.maxRotatedAuditFiles {
        let rotated = URL(fileURLWithPath: "\(url.path).\(idx)")
        if FileManager.default.fileExists(atPath: rotated.path) {
            let rotValid = (try? SecurityAuditLogger.verifyChain(at: rotated)) ?? false
            print("Rotated Segment .\(idx): \(rotValid ? "VALID" : "TAMPERED")")
        }
    }
    let logger = SecurityAuditLogger(fileURL: url)
    for ev in logger.recentEvents(limit: limit) {
        print("[\(ev.sequence)] \(ev.timestamp) \(ev.event.rawValue) device=\(ev.deviceId ?? "-") rssi=\(ev.rssi.map(String.init) ?? "-") reason=\(ev.reason ?? "-")")
    }
}

let args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first else {
    printUsage()
    exit(1)
}

do {
    switch command {
    case "pair":
        let minRSSI = parseIntArg("--min-rssi", in: args) ?? ProtocolConstants.defaultRSSIThreshold
        let requireRSSI = !args.contains("--allow-missing-rssi")
        try runServe(dryRun: true, pairingMode: true, minRSSI: minRSSI, requireRSSI: requireRSSI)
    case "serve":
        // Safe default: stay in dry-run unless explicit --real-unlock is supplied.
        let realUnlock = args.contains("--real-unlock")
        let dryRun = args.contains("--dry-run") || !realUnlock
        let minRSSI = parseIntArg("--min-rssi", in: args) ?? ProtocolConstants.defaultRSSIThreshold
        let requireRSSI = !args.contains("--allow-missing-rssi")
        try runServe(dryRun: dryRun, pairingMode: false, minRSSI: minRSSI, requireRSSI: requireRSSI)
    case "set-password":
        let requireTouchID = args.contains("--require-touch-id")
        try runSetPassword(requireTouchID: requireTouchID)
    case "clear-password":
        try runClearPassword()
    case "revoke":
        let targetId = args.dropFirst().first
        try runRevoke(deviceId: targetId)
    case "status":
        try runStatus()
    case "audit":
        let limit = parseIntArg("--limit", in: args) ?? 30
        try runAudit(limit: limit)
    default:
        printUsage()
        exit(1)
    }
} catch {
    fputs("Error: \(error.localizedDescription)\n", stderr)
    exit(1)
}

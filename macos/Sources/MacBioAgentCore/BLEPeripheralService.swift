import CoreBluetooth
import Foundation

public enum BluetoothAuthorizationState: String, Equatable, Sendable {
    case allowedAlways = "Allowed"
    case denied = "Denied"
    case restricted = "Restricted"
    case notDetermined = "Not Determined"

    public static func current() -> BluetoothAuthorizationState {
        switch CBManager.authorization {
        case .allowedAlways:
            return .allowedAlways
        case .denied:
            return .denied
        case .restricted:
            return .restricted
        case .notDetermined:
            return .notDetermined
        @unknown default:
            return .notDetermined
        }
    }
}

public final class BLEPeripheralService: NSObject, CBPeripheralManagerDelegate, @unchecked Sendable {
    private struct QueuedNotification {
        let targetCentralId: UUID?
        let chunk: Data
    }

    private static let maxPendingNotifications = 64
    private static let maxSubscribedCentrals = 8

    private let verifier: PasskeyVerifier
    private let unlocker: ScreenUnlocking
    private let localName: String
    private let rssiProvider: (@Sendable (UUID) -> Int?)?
    private let queue = DispatchQueue(label: "com.macbiounlock.ble.peripheral")
    private let stateLock = NSLock()

    private var _dryRun: Bool
    private var peripheralManager: CBPeripheralManager?
    private var challengeCharacteristic: CBMutableCharacteristic?
    private var responseCharacteristic: CBMutableCharacteristic?
    private var subscribedCentrals: [CBCentral] = []
    private var pendingNotifications: [QueuedNotification] = []
    private var expiryTimer: DispatchSourceTimer?
    private var isAdvertisingStarted = false
    private var isStarted = false
    private var _bluetoothStateText = "Stopped"
    private var _onLog: (@Sendable (String) -> Void)?
    private var _onStateChange: (@Sendable () -> Void)?

    public var dryRun: Bool {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _dryRun
        }
        set {
            stateLock.lock()
            _dryRun = newValue
            stateLock.unlock()
            log("Mode switched: dryRun=\(newValue)")
            notifyStateChanged()
        }
    }

    public var isAdvertising: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isAdvertisingStarted
    }

    public var bluetoothStateText: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _bluetoothStateText
    }

    public var connectedCentralCount: Int {
        queue.sync {
            subscribedCentrals.count
        }
    }

    public var onLog: (@Sendable (String) -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _onLog
        }
        set {
            stateLock.lock()
            _onLog = newValue
            stateLock.unlock()
        }
    }

    public var onStateChange: (@Sendable () -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _onStateChange
        }
        set {
            stateLock.lock()
            _onStateChange = newValue
            stateLock.unlock()
        }
    }

    public init(
        verifier: PasskeyVerifier,
        unlocker: ScreenUnlocking,
        dryRun: Bool = true,
        localName: String = "Fingo",
        rssiProvider: (@Sendable (UUID) -> Int?)? = nil
    ) {
        self.verifier = verifier
        self.unlocker = unlocker
        self._dryRun = dryRun
        self.localName = localName
        self.rssiProvider = rssiProvider
        super.init()

        self.verifier.onUnlockAuthorized = { [weak self] deviceId in
            guard let self else { return }
            self.log("Authorized unlock for device '\(deviceId)' (dryRun=\(self.dryRun))")
        }
        self.verifier.unlockExecutor = { [weak self] _ in
            guard let self else { return nil }
            switch self.unlocker.unlock(dryRun: self.dryRun) {
            case .success(let msg):
                self.log(msg)
                return nil
            case .failure(let error):
                self.log("Unlock failed: \(error.localizedDescription)")
                return Self.reasonCode(for: error)
            }
        }
    }

    /// Short, stable codes the phone turns into plain language.
    static func reasonCode(for error: Error) -> String {
        guard let e = error as? ScreenUnlockError else { return "unlock_failed" }
        switch e {
        case .screenNotLocked: return "mac_already_unlocked"
        case .accessibilityPermissionMissing: return "accessibility_missing"
        case .passwordNotConfigured: return "password_not_set"
        case .secureInputActive: return "secure_input_active"
        case .touchIDGateFailed: return "touch_id_required"
        case .eventSourceCreationFailed: return "keyboard_event_failed"
        }
    }

    public func start() {
        queue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let alreadyStarted = self.isStarted
            self.isStarted = true
            let isDryRun = self._dryRun
            self._bluetoothStateText = "Initializing..."
            self.stateLock.unlock()

            guard !alreadyStarted else { return }
            self.log("Starting BLE peripheral manager (macId=\(self.verifier.macId), dryRun=\(isDryRun))...")
            self.peripheralManager = CBPeripheralManager(delegate: self, queue: self.queue)
            self.startHousekeepingTimerOnQueue()
            self.notifyStateChanged()
        }
    }

    public func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.expiryTimer?.cancel()
            self.expiryTimer = nil
            self.peripheralManager?.stopAdvertising()
            self.peripheralManager?.removeAllServices()
            self.peripheralManager?.delegate = nil
            self.peripheralManager = nil
            self.challengeCharacteristic = nil
            self.responseCharacteristic = nil
            self.subscribedCentrals.removeAll()
            self.pendingNotifications.removeAll()
            self.setAdvertisingStarted(false)
            self.stateLock.lock()
            self.isStarted = false
            self._bluetoothStateText = "Stopped"
            self.stateLock.unlock()
            self.log("Stopped BLE peripheral manager.")
            self.notifyStateChanged()
        }
    }

    private func startHousekeepingTimerOnQueue() {
        expiryTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1.0, repeating: 1.0)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            if self.verifier.isPairingActive() && self.unlocker.isScreenLocked() {
                self.verifier.stopPairing(reason: "screen_locked")
                self.log("Pairing mode cancelled automatically because Mac screen locked.")
            } else if self.verifier.expirePairingIfNeeded() {
                self.log("Pairing mode expired.")
            }
        }
        timer.resume()
        expiryTimer = timer
    }

    private func setAdvertisingStarted(_ active: Bool) {
        stateLock.lock()
        isAdvertisingStarted = active
        stateLock.unlock()
    }

    private func setBluetoothStateText(_ text: String) {
        stateLock.lock()
        _bluetoothStateText = text
        stateLock.unlock()
        notifyStateChanged()
    }

    private func notifyStateChanged() {
        stateLock.lock()
        let cb = _onStateChange
        stateLock.unlock()
        cb?()
    }

    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        switch peripheral.state {
        case .poweredOn:
            setBluetoothStateText("Powered On")
            log("Bluetooth powered ON. Registering GATT service \(ProtocolConstants.serviceUUID)...")
            setupGATTService(on: peripheral)
        case .poweredOff:
            resetSessionState(peripheral: peripheral)
            setBluetoothStateText("Powered Off")
            log("Bluetooth is powered OFF.")
        case .resetting:
            resetSessionState(peripheral: peripheral)
            setBluetoothStateText("Resetting")
            log("Bluetooth is resetting.")
        case .unauthorized:
            resetSessionState(peripheral: peripheral)
            setBluetoothStateText("Unauthorized")
            log("Bluetooth permission unauthorized. Grant Bluetooth access in System Settings.")
        case .unsupported:
            resetSessionState(peripheral: peripheral)
            setBluetoothStateText("Unsupported")
            log("Bluetooth LE is unsupported on this Mac.")
        default:
            resetSessionState(peripheral: peripheral)
            setBluetoothStateText("Unknown (\(peripheral.state.rawValue))")
            log("Bluetooth state changed: \(peripheral.state.rawValue)")
        }
    }

    private func resetSessionState(peripheral: CBPeripheralManager) {
        setAdvertisingStarted(false)
        if peripheral.isAdvertising {
            peripheral.stopAdvertising()
        }
        subscribedCentrals.removeAll()
        pendingNotifications.removeAll()
        challengeCharacteristic = nil
        responseCharacteristic = nil
    }

    private func setupGATTService(on peripheral: CBPeripheralManager) {
        peripheral.removeAllServices()
        setAdvertisingStarted(false)

        let challengeUUID = CBUUID(string: ProtocolConstants.challengeCharacteristicUUID)
        let responseUUID = CBUUID(string: ProtocolConstants.responseCharacteristicUUID)
        let serviceUUID = CBUUID(string: ProtocolConstants.serviceUUID)

        let challengeChar = CBMutableCharacteristic(
            type: challengeUUID,
            properties: [.read, .notify],
            value: nil,
            permissions: [.readable]
        )
        let responseChar = CBMutableCharacteristic(
            type: responseUUID,
            properties: [.write, .writeWithoutResponse],
            value: nil,
            permissions: [.writeable]
        )

        let service = CBMutableService(type: serviceUUID, primary: true)
        service.characteristics = [challengeChar, responseChar]

        self.challengeCharacteristic = challengeChar
        self.responseCharacteristic = responseChar

        peripheral.add(service)
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        if let error {
            setAdvertisingStarted(false)
            log("Failed to add GATT service: \(error.localizedDescription)")
            notifyStateChanged()
            return
        }
        guard peripheral.state == .poweredOn else {
            setAdvertisingStarted(false)
            notifyStateChanged()
            return
        }
        guard !isAdvertising else { return }
        let advertisementData: [String: Any] = [
            CBAdvertisementDataServiceUUIDsKey: [CBUUID(string: ProtocolConstants.serviceUUID)],
            CBAdvertisementDataLocalNameKey: localName
        ]
        peripheral.startAdvertising(advertisementData)
    }

    public func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        if let error {
            setAdvertisingStarted(false)
            log("Failed to start advertising: \(error.localizedDescription)")
        } else {
            setAdvertisingStarted(true)
            log("GATT service added. Advertising as '\(localName)'...")
        }
        notifyStateChanged()
    }

    public func peripheralManager(
        _ peripheral: CBPeripheralManager,
        central: CBCentral,
        didSubscribeTo characteristic: CBCharacteristic
    ) {
        if !subscribedCentrals.contains(where: { $0.identifier == central.identifier }) {
            if subscribedCentrals.count >= Self.maxSubscribedCentrals {
                subscribedCentrals.removeFirst()
            }
            subscribedCentrals.append(central)
        }
        log("Central subscribed: \(central.identifier.uuidString)")
        flushPendingNotifications(on: peripheral)
        notifyStateChanged()
    }

    public func peripheralManager(
        _ peripheral: CBPeripheralManager,
        central: CBCentral,
        didUnsubscribeFrom characteristic: CBCharacteristic
    ) {
        subscribedCentrals.removeAll { $0.identifier == central.identifier }
        pendingNotifications.removeAll { $0.targetCentralId == central.identifier }
        if subscribedCentrals.isEmpty {
            pendingNotifications.removeAll()
        }
        log("Central unsubscribed: \(central.identifier.uuidString)")
        notifyStateChanged()
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
        guard request.characteristic.uuid == CBUUID(string: ProtocolConstants.challengeCharacteristicUUID) else {
            peripheral.respond(to: request, withResult: .attributeNotFound)
            return
        }

        do {
            let challenge = try verifier.issueChallenge()
            let data = try JSONEncoder().encode(challenge)
            if request.offset < 0 || request.offset > data.count {
                peripheral.respond(to: request, withResult: .invalidOffset)
                return
            }
            request.value = data.subdata(in: request.offset..<data.count)
            peripheral.respond(to: request, withResult: .success)
            log("Issued challenge via GATT Read (nonce prefix: \(challenge.nonceB64.prefix(8))...)")
        } catch {
            peripheral.respond(to: request, withResult: .unlikelyError)
        }
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        guard let firstRequest = requests.first else { return }
        log("GATT write received from \(firstRequest.central.identifier.uuidString): \(requests.count) request(s), \(requests.map { $0.value?.count ?? 0 }) bytes")

        var payloads: [Data] = []
        let expectedUUID = CBUUID(string: ProtocolConstants.responseCharacteristicUUID)
        for request in requests {
            guard request.characteristic.uuid == expectedUUID else {
                peripheral.respond(to: firstRequest, withResult: .attributeNotFound)
                return
            }
            guard let data = request.value, !data.isEmpty, data.count <= ProtocolConstants.maxIncomingMessageBytes else {
                peripheral.respond(to: firstRequest, withResult: .invalidAttributeValueLength)
                return
            }
            payloads.append(data)
        }

        peripheral.respond(to: firstRequest, withResult: .success)
        let centralId = firstRequest.central.identifier
        let rssi = rssiProvider?(centralId)

        for data in payloads {
            if let responsePayload = verifier.processIncomingData(data, rssi: rssi) {
                enqueueOrSendNotification(responsePayload, toCentralId: centralId, on: peripheral)
            }
        }
    }

    public func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        flushPendingNotifications(on: peripheral)
    }

    private func enqueueOrSendNotification(_ data: Data, toCentralId centralId: UUID?, on peripheral: CBPeripheralManager) {
        let targetCentral = centralId.flatMap { cid in subscribedCentrals.first { $0.identifier == cid } }
        let maxLen = targetCentral?.maximumUpdateValueLength
            ?? subscribedCentrals.map { $0.maximumUpdateValueLength }.min()
            ?? 20
        let chunkSize = max(20, maxLen)
        log("Notify \(data.count) bytes in chunks of \(chunkSize)")
        // A one-off picture needs far more chunks than a control message; allow it, still bounded (64 KB).
        let limit = max(Self.maxPendingNotifications * 8, data.count / chunkSize + 64)
        if pendingNotifications.count >= limit {
            pendingNotifications.removeAll()
        }
        var offset = 0
        while offset < data.count {
            let end = min(offset + chunkSize, data.count)
            pendingNotifications.append(
                QueuedNotification(
                    targetCentralId: centralId,
                    chunk: data.subdata(in: offset..<end)
                )
            )
            offset = end
        }
        flushPendingNotifications(on: peripheral)
    }

    private func flushPendingNotifications(on peripheral: CBPeripheralManager) {
        guard peripheral.state == .poweredOn,
              let challengeChar = challengeCharacteristic else {
            return
        }
        while !pendingNotifications.isEmpty {
            let next = pendingNotifications[0]
            let targets: [CBCentral]?
            if let cid = next.targetCentralId {
                if let matched = subscribedCentrals.first(where: { $0.identifier == cid }) {
                    targets = [matched]
                } else if subscribedCentrals.isEmpty {
                    targets = nil
                } else {
                    // Requesting central unsubscribed while other centrals are active; do not leak response to wrong device.
                    pendingNotifications.removeFirst()
                    continue
                }
            } else {
                targets = subscribedCentrals.isEmpty ? nil : subscribedCentrals
            }

            let sent = peripheral.updateValue(next.chunk, for: challengeChar, onSubscribedCentrals: targets)
            if sent {
                pendingNotifications.removeFirst()
            } else {
                break
            }
        }
    }

    private func log(_ message: String) {
        onLog?(message)
    }
}

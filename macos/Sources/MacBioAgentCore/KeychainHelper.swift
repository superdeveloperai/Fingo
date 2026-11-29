import CryptoKit
import Foundation
import Security

public struct PairedDeviceMetadata: Codable, Equatable, Sendable {
    public let deviceId: String
    public let deviceName: String?
    public let keyFingerprint: String
    public let attested: Bool
    public let attestationSummary: String?
    public let pairedAt: Date
    public let lastUsedAt: Date?

    public init(
        deviceId: String,
        deviceName: String? = nil,
        keyFingerprint: String,
        attested: Bool = false,
        attestationSummary: String? = nil,
        pairedAt: Date = Date(),
        lastUsedAt: Date? = nil
    ) {
        self.deviceId = deviceId
        self.deviceName = deviceName
        self.keyFingerprint = keyFingerprint
        self.attested = attested
        self.attestationSummary = attestationSummary
        self.pairedAt = pairedAt
        self.lastUsedAt = lastUsedAt
    }
}

public protocol KeyStorage: AnyObject, Sendable {
    func savePublicKey(_ x963Data: Data, forDeviceId deviceId: String) throws
    func savePublicKey(
        _ x963Data: Data,
        forDeviceId deviceId: String,
        deviceName: String?,
        attested: Bool,
        attestationSummary: String?
    ) throws
    func loadPublicKey(forDeviceId deviceId: String) throws -> Data?
    func deletePublicKey(forDeviceId deviceId: String) throws
    func saveChannelKey(_ key: Data, forDeviceId deviceId: String) throws
    func loadChannelKey(forDeviceId deviceId: String) throws -> Data?
    func listPairedDeviceIds() throws -> [String]
    func listPairedDeviceMetadata() throws -> [PairedDeviceMetadata]
    func markDeviceUsed(_ deviceId: String, at date: Date) throws
    func isDeviceRevoked(_ deviceId: String) throws -> Bool
    func revokeAllDevices() throws

    func saveLoginPassword(_ password: String) throws
    func loadLoginPassword() throws -> String?
    func hasLoginPassword() throws -> Bool
    func deleteLoginPassword() throws

    func setTouchIDGateEnabled(_ enabled: Bool) throws
    func isTouchIDGateEnabled() throws -> Bool

    func getOrCreateMacId() throws -> String
}

public extension KeyStorage {
    func savePublicKey(
        _ x963Data: Data,
        forDeviceId deviceId: String,
        attested: Bool,
        attestationSummary: String?
    ) throws {
        try savePublicKey(
            x963Data,
            forDeviceId: deviceId,
            deviceName: nil,
            attested: attested,
            attestationSummary: attestationSummary
        )
    }

    func savePublicKey(
        _ x963Data: Data,
        forDeviceId deviceId: String,
        deviceName: String?,
        attested: Bool,
        attestationSummary: String?
    ) throws {
        try savePublicKey(x963Data, forDeviceId: deviceId)
    }

    func listPairedDeviceMetadata() throws -> [PairedDeviceMetadata] {
        try listPairedDeviceIds().map { id in
            let fp: String
            if let key = try? loadPublicKey(forDeviceId: id) {
                fp = PairingCrypto.publicKeyFingerprint(key)
            } else {
                fp = "integrity-error"
            }
            return PairedDeviceMetadata(deviceId: id, keyFingerprint: fp)
        }
    }

    func markDeviceUsed(_ deviceId: String, at date: Date) throws {}
    func isDeviceRevoked(_ deviceId: String) throws -> Bool { false }
    func hasLoginPassword() throws -> Bool {
        guard let pw = try loadLoginPassword() else { return false }
        return !pw.isEmpty
    }
    func setTouchIDGateEnabled(_ enabled: Bool) throws {}
    func isTouchIDGateEnabled() throws -> Bool { false }
}

public enum KeychainError: Error, LocalizedError, Equatable {
    case unexpectedStatus(OSStatus)
    case invalidData
    case integrityCheckFailed

    public var errorDescription: String? {
        switch self {
        case .unexpectedStatus(let status):
            return "Keychain error: OSStatus \(status)"
        case .invalidData:
            return "Invalid data stored in Keychain"
        case .integrityCheckFailed:
            return "Pinned device key integrity verification failed"
        }
    }
}

public final class KeychainHelper: KeyStorage, @unchecked Sendable {
    private let service: String
    private let useStrictAccessACL: Bool
    private let macIdFileURL: URL?
    private let lock = NSLock()

    private static let publicKeyAccountPrefix = "pubkey:"
    private static let publicKeyMacAccountPrefix = "pubkey-mac:"
    private static let publicKeyMetaAccountPrefix = "pubkey-meta:"
    private static let channelKeyAccountPrefix = "channel-key:"
    private static let loginPasswordAccount = "mac-login-password"
    private static let macIdAccount = "mac-host-id"
    private static let integrityKeyAccount = "mac-key-integrity-secret"
    private static let touchIDGateAccount = "mac-touchid-gate-enabled"
    private static let revokedDevicesAccount = "mac-revoked-devices"

    public init(
        service: String = "com.macbiounlock.agent",
        useStrictAccessACL: Bool = true,
        macIdFileURL: URL? = nil
    ) {
        self.service = service
        self.useStrictAccessACL = useStrictAccessACL
        if let macIdFileURL {
            self.macIdFileURL = macIdFileURL
        } else if service == "com.macbiounlock.agent" {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            self.macIdFileURL = appSupport?.appendingPathComponent("MacBioUnlock/mac-id")
        } else {
            self.macIdFileURL = nil
        }
    }

    public func savePublicKey(_ x963Data: Data, forDeviceId deviceId: String) throws {
        try savePublicKey(
            x963Data,
            forDeviceId: deviceId,
            deviceName: nil,
            attested: false,
            attestationSummary: nil
        )
    }

    public func savePublicKey(
        _ x963Data: Data,
        forDeviceId deviceId: String,
        attested: Bool,
        attestationSummary: String?
    ) throws {
        try savePublicKey(
            x963Data,
            forDeviceId: deviceId,
            deviceName: nil,
            attested: attested,
            attestationSummary: attestationSummary
        )
    }

    public func savePublicKey(
        _ x963Data: Data,
        forDeviceId deviceId: String,
        deviceName: String?,
        attested: Bool,
        attestationSummary: String?
    ) throws {
        guard x963Data.count == ProtocolConstants.x963PublicKeyByteLength,
              (try? P256.Signing.PublicKey(x963Representation: x963Data)) != nil else {
            throw KeychainError.invalidData
        }
        lock.lock()
        defer { lock.unlock() }

        let macId = try getOrCreateMacIdLocked()
        let integrityKey = try getOrCreateIntegrityKeyLocked()
        let tag = Self.computeKeyIntegrityTag(
            integrityKey: integrityKey,
            macId: macId,
            deviceId: deviceId,
            x963Data: x963Data
        )

        try upsertItemLocked(data: x963Data, account: Self.publicKeyAccountPrefix + deviceId, applyAccessACL: useStrictAccessACL)
        try upsertItemLocked(data: tag, account: Self.publicKeyMacAccountPrefix + deviceId, applyAccessACL: useStrictAccessACL)

        let cleanName = deviceName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let meta = PairedDeviceMetadata(
            deviceId: deviceId,
            deviceName: (cleanName?.isEmpty == false) ? cleanName : nil,
            keyFingerprint: PairingCrypto.publicKeyFingerprint(x963Data),
            attested: attested,
            attestationSummary: attestationSummary,
            pairedAt: Date(),
            lastUsedAt: nil
        )
        if let metaData = try? JSONEncoder().encode(meta) {
            try? upsertItemLocked(data: metaData, account: Self.publicKeyMetaAccountPrefix + deviceId, applyAccessACL: false)
        }
        clearRevokedDeviceLocked(deviceId)
    }

    public func loadPublicKey(forDeviceId deviceId: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }

        guard let keyData = try fetchItemLocked(account: Self.publicKeyAccountPrefix + deviceId) else {
            return nil
        }
        guard keyData.count == ProtocolConstants.x963PublicKeyByteLength,
              (try? P256.Signing.PublicKey(x963Representation: keyData)) != nil else {
            throw KeychainError.integrityCheckFailed
        }
        guard let macTag = try fetchItemLocked(account: Self.publicKeyMacAccountPrefix + deviceId),
              let integrityKey = try fetchItemLocked(account: Self.integrityKeyAccount) else {
            throw KeychainError.integrityCheckFailed
        }
        let macId = try getOrCreateMacIdLocked()
        guard Self.verifyKeyIntegrityTag(
            macTag,
            integrityKey: integrityKey,
            macId: macId,
            deviceId: deviceId,
            x963Data: keyData
        ) else {
            throw KeychainError.integrityCheckFailed
        }
        return keyData
    }

    public func saveChannelKey(_ key: Data, forDeviceId deviceId: String) throws {
        lock.lock()
        defer { lock.unlock() }
        try upsertItemLocked(data: key, account: Self.channelKeyAccountPrefix + deviceId, applyAccessACL: useStrictAccessACL)
    }

    public func loadChannelKey(forDeviceId deviceId: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard let k = try fetchItemLocked(account: Self.channelKeyAccountPrefix + deviceId), k.count == 32 else { return nil }
        return k
    }

    public func deletePublicKey(forDeviceId deviceId: String) throws {
        lock.lock()
        defer { lock.unlock() }
        let existed = (try? fetchItemLocked(account: Self.publicKeyAccountPrefix + deviceId)) != nil
        // Mark revoked FIRST: that alone makes the phone unable to unlock, even if an item below can't be deleted.
        if existed {
            recordRevokedDevicesLocked([deviceId])
        }
        for account in [Self.publicKeyAccountPrefix, Self.publicKeyMacAccountPrefix, Self.publicKeyMetaAccountPrefix, Self.channelKeyAccountPrefix] {
            try deleteItemBestEffortLocked(account: account + deviceId)
        }
    }

    public func listPairedDeviceIds() throws -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return try listPairedDeviceIdsLocked()
    }

    public func listPairedDeviceMetadata() throws -> [PairedDeviceMetadata] {
        lock.lock()
        defer { lock.unlock() }
        let ids = try listPairedDeviceIdsLocked()
        return ids.map { deviceId in
            if let metaData = try? fetchItemLocked(account: Self.publicKeyMetaAccountPrefix + deviceId),
               let meta = try? JSONDecoder().decode(PairedDeviceMetadata.self, from: metaData) {
                return meta
            }
            if let keyData = try? fetchItemLocked(account: Self.publicKeyAccountPrefix + deviceId) {
                return PairedDeviceMetadata(
                    deviceId: deviceId,
                    keyFingerprint: PairingCrypto.publicKeyFingerprint(keyData)
                )
            }
            return PairedDeviceMetadata(deviceId: deviceId, keyFingerprint: "unknown")
        }
    }

    public func markDeviceUsed(_ deviceId: String, at date: Date) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let metaData = try? fetchItemLocked(account: Self.publicKeyMetaAccountPrefix + deviceId),
              let existing = try? JSONDecoder().decode(PairedDeviceMetadata.self, from: metaData) else {
            return
        }
        let updated = PairedDeviceMetadata(
            deviceId: existing.deviceId,
            deviceName: existing.deviceName,
            keyFingerprint: existing.keyFingerprint,
            attested: existing.attested,
            attestationSummary: existing.attestationSummary,
            pairedAt: existing.pairedAt,
            lastUsedAt: date
        )
        if let encoded = try? JSONEncoder().encode(updated) {
            try? upsertItemLocked(data: encoded, account: Self.publicKeyMetaAccountPrefix + deviceId, applyAccessACL: false)
        }
    }

    public func isDeviceRevoked(_ deviceId: String) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return loadRevokedDevicesLocked().contains(deviceId)
    }

    public func revokeAllDevices() throws {
        lock.lock()
        defer { lock.unlock() }
        let existingIds = try listPairedDeviceIdsLocked()
        if !existingIds.isEmpty {
            recordRevokedDevicesLocked(existingIds)
        }
        for deviceId in existingIds {
            for account in [Self.publicKeyAccountPrefix, Self.publicKeyMacAccountPrefix, Self.publicKeyMetaAccountPrefix, Self.channelKeyAccountPrefix] {
                try deleteItemBestEffortLocked(account: account + deviceId)
            }
        }
    }

    public func saveLoginPassword(_ password: String) throws {
        guard var data = password.data(using: .utf8), !data.isEmpty else {
            throw KeychainError.invalidData
        }
        defer { data.resetBytes(in: 0..<data.count) }
        lock.lock()
        defer { lock.unlock() }
        try upsertItemLocked(data: data, account: Self.loginPasswordAccount, applyAccessACL: useStrictAccessACL)
    }

    public func loadLoginPassword() throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard var data = try fetchItemLocked(account: Self.loginPasswordAccount) else {
            return nil
        }
        defer { data.resetBytes(in: 0..<data.count) }
        guard let password = String(data: data, encoding: .utf8) else {
            throw KeychainError.invalidData
        }
        return password
    }

    public func hasLoginPassword() throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        var prevAllowed: DarwinBoolean = true
        SecKeychainGetUserInteractionAllowed(&prevAllowed)
        SecKeychainSetUserInteractionAllowed(false)
        defer { SecKeychainSetUserInteractionAllowed(prevAllowed.boolValue) }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.loginPasswordAccount,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return false
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
        return true
    }

    public func deleteLoginPassword() throws {
        lock.lock()
        defer { lock.unlock() }
        try deleteItemLocked(account: Self.loginPasswordAccount)
    }

    public func setTouchIDGateEnabled(_ enabled: Bool) throws {
        lock.lock()
        defer { lock.unlock() }
        let byte: UInt8 = enabled ? 1 : 0
        try upsertItemLocked(data: Data([byte]), account: Self.touchIDGateAccount, applyAccessACL: false)
    }

    public func isTouchIDGateEnabled() throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try fetchItemLocked(account: Self.touchIDGateAccount),
              let first = data.first else {
            return false
        }
        return first == 1
    }

    public func getOrCreateMacId() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        return try getOrCreateMacIdLocked()
    }

    private func getOrCreateMacIdLocked() throws -> String {
        if let macIdFileURL,
           let fileData = try? Data(contentsOf: macIdFileURL),
           let existing = String(data: fileData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !existing.isEmpty {
            return existing
        }
        if let existingData = try? fetchItemLocked(account: Self.macIdAccount),
           let existing = String(data: existingData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !existing.isEmpty {
            if let macIdFileURL {
                persistMacIdFile(existing, to: macIdFileURL)
            }
            return existing
        }
        let generated = UUID().uuidString.lowercased()
        if let macIdFileURL {
            persistMacIdFile(generated, to: macIdFileURL)
            return generated
        }
        guard let data = generated.data(using: .utf8) else {
            throw KeychainError.invalidData
        }
        try upsertItemLocked(data: data, account: Self.macIdAccount, applyAccessACL: false)
        return generated
    }

    private func persistMacIdFile(_ macId: String, to url: URL) {
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? Data(macId.utf8).write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func getOrCreateIntegrityKeyLocked() throws -> Data {
        if let existing = try fetchItemLocked(account: Self.integrityKeyAccount),
           existing.count == 32 {
            return existing
        }
        let generated = try PasskeyVerifier.randomBytes(count: 32)
        try upsertItemLocked(data: generated, account: Self.integrityKeyAccount, applyAccessACL: useStrictAccessACL)
        return generated
    }

    private func loadRevokedDevicesLocked() -> Set<String> {
        guard let data = try? fetchItemLocked(account: Self.revokedDevicesAccount),
              let ids = try? JSONDecoder().decode([String].self, from: data) else {
            return []
        }
        return Set(ids)
    }

    private func recordRevokedDevicesLocked(_ deviceIds: [String]) {
        var set = loadRevokedDevicesLocked()
        for id in deviceIds {
            set.insert(id)
        }
        // Keep bounded history
        let bounded = Array(set.sorted().suffix(64))
        if let encoded = try? JSONEncoder().encode(bounded) {
            try? upsertItemLocked(data: encoded, account: Self.revokedDevicesAccount, applyAccessACL: false)
        }
    }

    private func clearRevokedDeviceLocked(_ deviceId: String) {
        var set = loadRevokedDevicesLocked()
        guard set.remove(deviceId) != nil else { return }
        if let encoded = try? JSONEncoder().encode(Array(set.sorted())) {
            try? upsertItemLocked(data: encoded, account: Self.revokedDevicesAccount, applyAccessACL: false)
        }
    }

    private static func computeKeyIntegrityTag(
        integrityKey: Data,
        macId: String,
        deviceId: String,
        x963Data: Data
    ) -> Data {
        var payload = Data("PINNED-PUBKEY-V1|\(macId)|\(deviceId)|".utf8)
        payload.append(x963Data)
        let symKey = SymmetricKey(data: integrityKey)
        return Data(HMAC<SHA256>.authenticationCode(for: payload, using: symKey))
    }

    private static func verifyKeyIntegrityTag(
        _ tag: Data,
        integrityKey: Data,
        macId: String,
        deviceId: String,
        x963Data: Data
    ) -> Bool {
        var payload = Data("PINNED-PUBKEY-V1|\(macId)|\(deviceId)|".utf8)
        payload.append(x963Data)
        let symKey = SymmetricKey(data: integrityKey)
        return HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: payload, using: symKey)
    }

    private func listPairedDeviceIdsLocked() throws -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
        guard let items = result as? [[String: Any]] else {
            throw KeychainError.invalidData
        }
        let revoked = loadRevokedDevicesLocked()
        return items.compactMap { attrs in
            guard let account = attrs[kSecAttrAccount as String] as? String,
                  account.hasPrefix(Self.publicKeyAccountPrefix) else {
                return nil
            }
            let id = String(account.dropFirst(Self.publicKeyAccountPrefix.count))
            return revoked.contains(id) ? nil : id
        }.sorted()
    }

    private func makeTrustedAppAccess(label: String) -> SecAccess? {
        var trustedApps: [SecTrustedApplication] = []
        var selfApp: SecTrustedApplication?
        if SecTrustedApplicationCreateFromPath(nil, &selfApp) == errSecSuccess, let selfApp {
            trustedApps.append(selfApp)
        }
        if let execURL = Bundle.main.executableURL {
            let dir = execURL.deletingLastPathComponent()
            for sibling in ["macbio-agent", "MacBioMenuBar"] {
                let siblingPath = dir.appendingPathComponent(sibling).path
                if FileManager.default.isExecutableFile(atPath: siblingPath) {
                    var appRef: SecTrustedApplication?
                    if SecTrustedApplicationCreateFromPath(siblingPath, &appRef) == errSecSuccess, let appRef {
                        trustedApps.append(appRef)
                    }
                }
            }
        }
        var access: SecAccess?
        let list: CFArray? = trustedApps.isEmpty ? nil : (trustedApps as CFArray)
        let status = SecAccessCreate(label as CFString, list, &access)
        return status == errSecSuccess ? access : nil
    }

    // Note: macOS SecAccessControlCreateWithFlags / kSecAttrAccessControl requires the Data Protection
    // Keychain (keychain-access-groups entitlement + provisioning profile; unentitled SwiftPM CLI tools
    // receive errSecMissingEntitlement -34018). Therefore we enforce kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    // kSecAttrSynchronizable=false, and SecAccess trusted-app ACLs on the login keychain.
    private func upsertItemLocked(data: Data, account: String, applyAccessACL: Bool) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw KeychainError.unexpectedStatus(updateStatus)
        }

        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        addQuery[kSecAttrSynchronizable as String] = kCFBooleanFalse
        addQuery[kSecAttrLabel as String] = "MacBioUnlock (\(account))"
        if applyAccessACL, let access = makeTrustedAppAccess(label: "MacBioUnlock (\(account))") {
            addQuery[kSecAttrAccess as String] = access
        }

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            let retryStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
            guard retryStatus == errSecSuccess else {
                throw KeychainError.unexpectedStatus(retryStatus)
            }
            return
        }
        guard addStatus == errSecSuccess else {
            throw KeychainError.unexpectedStatus(addStatus)
        }
    }

    private func fetchItemLocked(account: String) throws -> Data? {
        var prevAllowed: DarwinBoolean = true
        SecKeychainGetUserInteractionAllowed(&prevAllowed)
        SecKeychainSetUserInteractionAllowed(false)
        defer { SecKeychainSetUserInteractionAllowed(prevAllowed.boolValue) }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
        guard let data = result as? Data else {
            throw KeychainError.invalidData
        }
        return data
    }

    /// Deleting an item that an *older copy of this app* created can be refused by macOS (owner/ACL mismatch,
    /// -25244 / -25293). That must not block a revocation: the device is already on the revoked list, which the
    /// verifier and the device list both honour, so the leftover key is inert.
    private func deleteItemBestEffortLocked(account: String) throws {
        do {
            try deleteItemLocked(account: account)
        } catch KeychainError.unexpectedStatus(let status) where status == errSecInvalidOwnerEdit || status == errSecAuthFailed {
            return
        }
    }

    private func deleteItemLocked(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecItemNotFound || status == errSecSuccess {
            return
        }
        throw KeychainError.unexpectedStatus(status)
    }
}

public final class InMemoryKeyStorage: KeyStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var publicKeys: [String: Data] = [:]
    private var integrityTags: [String: Data] = [:]
    private var metadata: [String: PairedDeviceMetadata] = [:]
    private var channelKeys: [String: Data] = [:]
    private var revokedDevices: Set<String> = []
    private let integrityKey: SymmetricKey
    private var password: String?
    private var touchIDGateEnabled = false
    private var macId: String

    public init(macId: String = UUID().uuidString.lowercased()) {
        self.macId = macId
        self.integrityKey = SymmetricKey(size: .bits256)
    }

    public func savePublicKey(_ x963Data: Data, forDeviceId deviceId: String) throws {
        try savePublicKey(
            x963Data,
            forDeviceId: deviceId,
            deviceName: nil,
            attested: false,
            attestationSummary: nil
        )
    }

    public func savePublicKey(
        _ x963Data: Data,
        forDeviceId deviceId: String,
        attested: Bool,
        attestationSummary: String?
    ) throws {
        try savePublicKey(
            x963Data,
            forDeviceId: deviceId,
            deviceName: nil,
            attested: attested,
            attestationSummary: attestationSummary
        )
    }

    public func savePublicKey(
        _ x963Data: Data,
        forDeviceId deviceId: String,
        deviceName: String?,
        attested: Bool,
        attestationSummary: String?
    ) throws {
        guard x963Data.count == ProtocolConstants.x963PublicKeyByteLength,
              (try? P256.Signing.PublicKey(x963Representation: x963Data)) != nil else {
            throw KeychainError.invalidData
        }
        lock.lock()
        defer { lock.unlock() }
        publicKeys[deviceId] = x963Data
        integrityTags[deviceId] = computeTag(deviceId: deviceId, x963Data: x963Data)
        let cleanName = deviceName?.trimmingCharacters(in: .whitespacesAndNewlines)
        metadata[deviceId] = PairedDeviceMetadata(
            deviceId: deviceId,
            deviceName: (cleanName?.isEmpty == false) ? cleanName : nil,
            keyFingerprint: PairingCrypto.publicKeyFingerprint(x963Data),
            attested: attested,
            attestationSummary: attestationSummary,
            pairedAt: Date(),
            lastUsedAt: nil
        )
        revokedDevices.remove(deviceId)
    }

    public func loadPublicKey(forDeviceId deviceId: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = publicKeys[deviceId] else {
            return nil
        }
        guard let tag = integrityTags[deviceId] else {
            throw KeychainError.integrityCheckFailed
        }
        var payload = Data("PINNED-PUBKEY-V1|\(macId)|\(deviceId)|".utf8)
        payload.append(data)
        guard HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: payload, using: integrityKey) else {
            throw KeychainError.integrityCheckFailed
        }
        return data
    }

    /// Test helper simulating out-of-band storage tampering without updating the HMAC tag.
    public func tamperPublicKeyForTesting(forDeviceId deviceId: String, with replacement: Data) {
        lock.lock()
        defer { lock.unlock() }
        publicKeys[deviceId] = replacement
    }

    public func saveChannelKey(_ key: Data, forDeviceId deviceId: String) throws {
        lock.lock(); defer { lock.unlock() }
        channelKeys[deviceId] = key
    }

    public func loadChannelKey(forDeviceId deviceId: String) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        return channelKeys[deviceId]
    }

    public func deletePublicKey(forDeviceId deviceId: String) throws {
        lock.lock()
        defer { lock.unlock() }
        channelKeys.removeValue(forKey: deviceId)
        if publicKeys.removeValue(forKey: deviceId) != nil {
            revokedDevices.insert(deviceId)
        }
        integrityTags.removeValue(forKey: deviceId)
        metadata.removeValue(forKey: deviceId)
    }

    public func listPairedDeviceIds() throws -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return publicKeys.keys.sorted()
    }

    public func listPairedDeviceMetadata() throws -> [PairedDeviceMetadata] {
        lock.lock()
        defer { lock.unlock() }
        return publicKeys.keys.sorted().compactMap { metadata[$0] }
    }

    public func markDeviceUsed(_ deviceId: String, at date: Date) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let existing = metadata[deviceId] else { return }
        metadata[deviceId] = PairedDeviceMetadata(
            deviceId: existing.deviceId,
            deviceName: existing.deviceName,
            keyFingerprint: existing.keyFingerprint,
            attested: existing.attested,
            attestationSummary: existing.attestationSummary,
            pairedAt: existing.pairedAt,
            lastUsedAt: date
        )
    }

    public func isDeviceRevoked(_ deviceId: String) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return revokedDevices.contains(deviceId)
    }

    public func revokeAllDevices() throws {
        lock.lock()
        defer { lock.unlock() }
        for id in publicKeys.keys {
            revokedDevices.insert(id)
        }
        publicKeys.removeAll()
        integrityTags.removeAll()
        metadata.removeAll()
        channelKeys.removeAll()
    }

    public func saveLoginPassword(_ password: String) throws {
        lock.lock()
        defer { lock.unlock() }
        self.password = password
    }

    public func loadLoginPassword() throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        return password
    }

    public func hasLoginPassword() throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return password?.isEmpty == false
    }

    public func deleteLoginPassword() throws {
        lock.lock()
        defer { lock.unlock() }
        password = nil
    }

    public func setTouchIDGateEnabled(_ enabled: Bool) throws {
        lock.lock()
        defer { lock.unlock() }
        touchIDGateEnabled = enabled
    }

    public func isTouchIDGateEnabled() throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return touchIDGateEnabled
    }

    public func getOrCreateMacId() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        return macId
    }

    private func computeTag(deviceId: String, x963Data: Data) -> Data {
        var payload = Data("PINNED-PUBKEY-V1|\(macId)|\(deviceId)|".utf8)
        payload.append(x963Data)
        return Data(HMAC<SHA256>.authenticationCode(for: payload, using: integrityKey))
    }
}

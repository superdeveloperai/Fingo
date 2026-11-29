import CryptoKit
import Foundation

public enum AuditEventType: String, Codable, Sendable {
    case pairStart = "PAIR_START"
    case pairSuccess = "PAIR_SUCCESS"
    case pairDenied = "PAIR_DENIED"
    case pairLocked = "PAIR_LOCKED"
    case pairExpired = "PAIR_EXPIRED"
    case challengeIssued = "CHALLENGE_ISSUED"
    case unlockAllowed = "UNLOCK_ALLOWED"
    case unlockDenied = "UNLOCK_DENIED"
    case deviceRevoked = "DEVICE_REVOKED"
    case configChanged = "CONFIG_CHANGED"
}

public struct SecurityAuditEvent: Codable, Equatable, Sendable {
    public let sequence: UInt64
    public let timestamp: String
    public let event: AuditEventType
    public let deviceId: String?
    public let macId: String
    public let rssi: Int?
    public let reason: String?
    public let dryRun: Bool?
    public let prevHash: String
    public let entryHash: String

    public static func computeHash(
        sequence: UInt64,
        timestamp: String,
        event: AuditEventType,
        deviceId: String?,
        macId: String,
        rssi: Int?,
        reason: String?,
        dryRun: Bool?,
        prevHash: String
    ) -> String {
        let canonical = [
            String(sequence),
            timestamp,
            event.rawValue,
            deviceId ?? "",
            macId,
            rssi.map(String.init) ?? "",
            reason ?? "",
            dryRun.map(String.init) ?? "",
            prevHash
        ].joined(separator: "|")
        let digest = SHA256.hash(data: Data(canonical.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

public final class SecurityAuditLogger: @unchecked Sendable {
    private static let genesisHash = String(repeating: "0", count: 64)
    private static let maxInMemoryEvents = 250

    private let lock = NSLock()
    private let fileURL: URL?
    private let maxFileBytes: Int
    private let maxRotatedFiles: Int
    private let nowProvider: () -> Date
    private var nextSequence: UInt64 = 1
    private var lastHash: String = SecurityAuditLogger.genesisHash
    private var recent: [SecurityAuditEvent] = []

    public init(
        fileURL: URL? = nil,
        maxFileBytes: Int = ProtocolConstants.maxAuditLogBytes,
        maxRotatedFiles: Int = ProtocolConstants.maxRotatedAuditFiles,
        nowProvider: @escaping () -> Date = Date.init
    ) {
        self.fileURL = fileURL
        self.maxFileBytes = max(256, maxFileBytes)
        self.maxRotatedFiles = max(1, maxRotatedFiles)
        self.nowProvider = nowProvider
        if let fileURL {
            loadExistingTail(from: fileURL)
        }
    }

    public static func defaultAuditURL() -> URL {
        URL(fileURLWithPath: NSHomeDirectory() + "/Library/Logs/MacBioUnlock/audit.log")
    }

    @discardableResult
    public func record(
        event: AuditEventType,
        deviceId: String? = nil,
        macId: String,
        rssi: Int? = nil,
        reason: String? = nil,
        dryRun: Bool? = nil
    ) -> SecurityAuditEvent {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let ts = formatter.string(from: nowProvider())
        let safeDeviceId = deviceId.map(Self.sanitize)
        let safeMacId = Self.sanitize(macId)
        let safeReason = reason.map(Self.sanitize)

        lock.lock()
        defer { lock.unlock() }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]

        // Rotate before encoding next entry if current file reached size threshold.
        if let fileURL {
            let currentSize = Self.fileSize(at: fileURL)
            if currentSize >= maxFileBytes {
                rotateFilesLocked(baseURL: fileURL)
                nextSequence = 1
                lastHash = Self.genesisHash
            }
        }

        let seq = nextSequence
        let prev = lastHash
        let hash = SecurityAuditEvent.computeHash(
            sequence: seq,
            timestamp: ts,
            event: event,
            deviceId: safeDeviceId,
            macId: safeMacId,
            rssi: rssi,
            reason: safeReason,
            dryRun: dryRun,
            prevHash: prev
        )
        let entry = SecurityAuditEvent(
            sequence: seq,
            timestamp: ts,
            event: event,
            deviceId: safeDeviceId,
            macId: safeMacId,
            rssi: rssi,
            reason: safeReason,
            dryRun: dryRun,
            prevHash: prev,
            entryHash: hash
        )
        nextSequence = seq + 1
        lastHash = hash
        recent.append(entry)
        if recent.count > Self.maxInMemoryEvents {
            recent.removeFirst(recent.count - Self.maxInMemoryEvents)
        }
        appendToDiskLocked(entry, encoder: encoder)
        return entry
    }

    public func recentEvents(limit: Int = 100) -> [SecurityAuditEvent] {
        lock.lock()
        defer { lock.unlock() }
        guard limit > 0 else { return [] }
        return Array(recent.suffix(limit))
    }

    public static func verifyChain(at url: URL) throws -> Bool {
        let data = try Data(contentsOf: url)
        guard let text = String(data: data, encoding: .utf8) else { return false }
        let lines = text.split(whereSeparator: \.isNewline).filter { !$0.isEmpty }
        var expectedPrev = genesisHash
        var expectedSeq: UInt64 = 1
        let decoder = JSONDecoder()

        for line in lines {
            guard let lineData = line.data(using: .utf8),
                  let event = try? decoder.decode(SecurityAuditEvent.self, from: lineData) else {
                return false
            }
            if event.sequence != expectedSeq || event.prevHash != expectedPrev {
                return false
            }
            let recomputed = SecurityAuditEvent.computeHash(
                sequence: event.sequence,
                timestamp: event.timestamp,
                event: event.event,
                deviceId: event.deviceId,
                macId: event.macId,
                rssi: event.rssi,
                reason: event.reason,
                dryRun: event.dryRun,
                prevHash: event.prevHash
            )
            if recomputed != event.entryHash {
                return false
            }
            expectedPrev = event.entryHash
            expectedSeq += 1
        }
        return true
    }

    private func loadExistingTail(from url: URL) {
        guard let data = try? Data(contentsOf: url),
              let text = String(data: data, encoding: .utf8) else {
            return
        }
        let decoder = JSONDecoder()
        let lines = text.split(whereSeparator: \.isNewline)
        var parsed: [SecurityAuditEvent] = []
        for line in lines.suffix(Self.maxInMemoryEvents) {
            if let lineData = line.data(using: .utf8),
               let ev = try? decoder.decode(SecurityAuditEvent.self, from: lineData) {
                parsed.append(ev)
            }
        }
        if let last = parsed.last {
            nextSequence = last.sequence + 1
            lastHash = last.entryHash
        }
        recent = parsed
    }

    private func rotateFilesLocked(baseURL: URL) {
        let fm = FileManager.default
        let oldest = URL(fileURLWithPath: "\(baseURL.path).\(maxRotatedFiles)")
        if fm.fileExists(atPath: oldest.path) {
            try? fm.removeItem(at: oldest)
        }
        if maxRotatedFiles >= 2 {
            for idx in stride(from: maxRotatedFiles - 1, through: 1, by: -1) {
                let src = URL(fileURLWithPath: "\(baseURL.path).\(idx)")
                let dst = URL(fileURLWithPath: "\(baseURL.path).\(idx + 1)")
                if fm.fileExists(atPath: src.path) {
                    try? fm.removeItem(at: dst)
                    try? fm.moveItem(at: src, to: dst)
                    try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: dst.path)
                }
            }
        }
        if fm.fileExists(atPath: baseURL.path) {
            let firstRotated = URL(fileURLWithPath: "\(baseURL.path).1")
            try? fm.removeItem(at: firstRotated)
            try? fm.moveItem(at: baseURL, to: firstRotated)
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: firstRotated.path)
        }
    }

    private func appendToDiskLocked(_ entry: SecurityAuditEvent, encoder: JSONEncoder) {
        guard let fileURL else { return }
        guard var data = try? encoder.encode(entry) else { return }
        data.append(0x0A)
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: fileURL.path) {
            FileManager.default.createFile(
                atPath: fileURL.path,
                contents: data,
                attributes: [.posixPermissions: 0o600]
            )
        } else if let handle = try? FileHandle(forWritingTo: fileURL) {
            handle.seekToEndOfFile()
            handle.write(data)
            try? handle.close()
        }
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }

    private static func fileSize(at url: URL) -> Int {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let num = attrs[.size] as? NSNumber else {
            return 0
        }
        return num.intValue
    }

    private static func sanitize(_ input: String) -> String {
        let filtered = input.unicodeScalars.filter { scalar in
            scalar.value >= 0x20 && scalar.value != 0x7F
        }
        return String(String.UnicodeScalarView(filtered)).prefix(128).description
    }
}

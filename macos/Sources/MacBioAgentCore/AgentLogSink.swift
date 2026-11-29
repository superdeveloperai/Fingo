import Foundation

public final class AgentLogSink: @unchecked Sendable {
    private let lock = NSLock()
    private let logURL: URL?
    private let mirrorToStdout: Bool
    private let maxFileBytes: Int
    private let maxRotatedFiles: Int
    private let onLine: (@Sendable (String) -> Void)?

    public static func defaultLogURL() -> URL {
        URL(fileURLWithPath: NSHomeDirectory() + "/Library/Logs/MacBioUnlock/mac-agent.log")
    }

    public init(
        logURL: URL? = AgentLogSink.defaultLogURL(),
        mirrorToStdout: Bool = true,
        maxFileBytes: Int = ProtocolConstants.maxAgentLogBytes,
        maxRotatedFiles: Int = ProtocolConstants.maxRotatedAgentLogFiles,
        onLine: (@Sendable (String) -> Void)? = nil
    ) {
        self.logURL = logURL
        self.mirrorToStdout = mirrorToStdout
        self.maxFileBytes = max(256, maxFileBytes)
        self.maxRotatedFiles = max(1, maxRotatedFiles)
        self.onLine = onLine
        if let logURL {
            try? FileManager.default.createDirectory(
                at: logURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
        }
    }

    public func append(_ message: String) {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let clean = message
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
        let line = "\(formatter.string(from: Date())) [MacBioAgent] \(clean)"
        let fileLine = line + "\n"

        lock.lock()
        if mirrorToStdout {
            FileHandle.standardOutput.write(Data(fileLine.utf8))
        }
        if let logURL, let data = fileLine.data(using: .utf8) {
            if Self.fileSize(at: logURL) >= maxFileBytes {
                rotateFilesLocked(baseURL: logURL)
            }
            if !FileManager.default.fileExists(atPath: logURL.path) {
                FileManager.default.createFile(
                    atPath: logURL.path,
                    contents: data,
                    attributes: [.posixPermissions: 0o600]
                )
            } else if let handle = try? FileHandle(forWritingTo: logURL) {
                handle.seekToEndOfFile()
                handle.write(data)
                try? handle.close()
            }
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: logURL.path)
        }
        lock.unlock()

        onLine?(line)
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

    private static func fileSize(at url: URL) -> Int {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let num = attrs[.size] as? NSNumber else {
            return 0
        }
        return num.intValue
    }
}

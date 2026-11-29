import ApplicationServices
import Carbon.HIToolbox
import CoreGraphics
import Foundation
import IOKit.pwr_mgt
import LocalAuthentication

public protocol BiometricAuthenticating: Sendable {
    func isAvailable() -> Bool
    func authenticate(reason: String) -> Result<Void, Error>
}

public final class LocalAuthenticationGate: BiometricAuthenticating, @unchecked Sendable {
    public init() {}

    public func isAvailable() -> Bool {
        let context = LAContext()
        var err: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) {
            return true
        }
        return context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err)
    }

    public func authenticate(reason: String) -> Result<Void, Error> {
        let context = LAContext()
        var evalError: NSError?
        let policy: LAPolicy
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &evalError) {
            policy = .deviceOwnerAuthenticationWithBiometrics
        } else if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &evalError) {
            policy = .deviceOwnerAuthentication
        } else {
            return .failure(
                evalError ?? NSError(
                    domain: "MacBioAgent",
                    code: -1,
                    userInfo: [NSLocalizedDescriptionKey: "Touch ID / owner authentication unavailable."]
                )
            )
        }

        let semaphore = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable {
            var result: Result<Void, Error> = .failure(
                NSError(domain: "MacBioAgent", code: -2, userInfo: [NSLocalizedDescriptionKey: "Authentication timed out"])
            )
        }
        let box = Box()
        context.evaluatePolicy(policy, localizedReason: reason) { success, error in
            if success {
                box.result = .success(())
            } else {
                box.result = .failure(
                    error ?? NSError(
                        domain: "MacBioAgent",
                        code: -3,
                        userInfo: [NSLocalizedDescriptionKey: "Authentication cancelled"]
                    )
                )
            }
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + 60)
        return box.result
    }
}

public protocol ScreenUnlocking: Sendable {
    func isScreenLocked() -> Bool
    func isAccessibilityTrusted(prompt: Bool) -> Bool
    func isSecureInputEnabled() -> Bool
    func verifyTouchIDGateIfRequired(reason: String) -> Result<Void, Error>
    func unlock(dryRun: Bool) -> Result<String, Error>
}

public extension ScreenUnlocking {
    func isSecureInputEnabled() -> Bool { false }
}

public enum ScreenUnlockError: Error, LocalizedError, Equatable {
    case accessibilityPermissionMissing
    case passwordNotConfigured
    case screenNotLocked
    case secureInputActive
    case touchIDGateFailed(String)
    case eventSourceCreationFailed

    public var errorDescription: String? {
        switch self {
        case .accessibilityPermissionMissing:
            return "Accessibility permission is required to submit login password via CGEvent. Grant access in System Settings > Privacy & Security > Accessibility."
        case .passwordNotConfigured:
            return "No Mac login password stored in Keychain. Run `macbio-agent set-password` first."
        case .screenNotLocked:
            return "Refused real unlock because the Mac screen is NOT locked (prevents typing password into an active app)."
        case .secureInputActive:
            return "Refused CGEvent typing while Secure Event Input is active."
        case .touchIDGateFailed(let detail):
            return "Touch ID gate denied action: \(detail)"
        case .eventSourceCreationFailed:
            return "Failed to create CGEventSource for keyboard input."
        }
    }
}

public final class ScreenUnlocker: ScreenUnlocking, @unchecked Sendable {
    private let storage: KeyStorage
    private let touchIDGate: BiometricAuthenticating
    private let screenLockChecker: @Sendable () -> Bool
    private let accessibilityChecker: @Sendable (Bool) -> Bool
    private let secureInputChecker: @Sendable () -> Bool
    private let enforceTouchIDOnRealUnlock: Bool
    private let rejectWhenSecureInputActive: Bool
    private let wakeHandler: (@Sendable () -> Void)?
    private let keyEventPoster: (@Sendable (_ unicodeChar: UInt16?, _ virtualKey: CGKeyCode, _ keyDown: Bool) throws -> Void)?
    private let eventPoster: (@Sendable ([UInt16]) throws -> Void)?
    private let postWakeDelaySeconds: TimeInterval
    private let keystrokeDelaySeconds: TimeInterval

    public init(
        storage: KeyStorage,
        touchIDGate: BiometricAuthenticating = LocalAuthenticationGate(),
        enforceTouchIDOnRealUnlock: Bool = false,
        rejectWhenSecureInputActive: Bool = false,
        screenLockChecker: (@Sendable () -> Bool)? = nil,
        accessibilityChecker: (@Sendable (Bool) -> Bool)? = nil,
        secureInputChecker: (@Sendable () -> Bool)? = nil,
        wakeHandler: (@Sendable () -> Void)? = nil,
        keyEventPoster: (@Sendable (_ unicodeChar: UInt16?, _ virtualKey: CGKeyCode, _ keyDown: Bool) throws -> Void)? = nil,
        eventPoster: (@Sendable ([UInt16]) throws -> Void)? = nil,
        postWakeDelaySeconds: TimeInterval = 0.35,
        keystrokeDelaySeconds: TimeInterval = 0.008
    ) {
        self.storage = storage
        self.touchIDGate = touchIDGate
        self.enforceTouchIDOnRealUnlock = enforceTouchIDOnRealUnlock
        self.rejectWhenSecureInputActive = rejectWhenSecureInputActive
        self.screenLockChecker = screenLockChecker ?? {
            guard let dict = CGSessionCopyCurrentDictionary() as? [String: Any] else {
                return false
            }
            if let locked = dict["CGSSessionScreenIsLocked"] as? Bool {
                return locked
            }
            if let lockedNum = dict["CGSSessionScreenIsLocked"] as? NSNumber {
                return lockedNum.boolValue
            }
            return false
        }
        self.accessibilityChecker = accessibilityChecker ?? { prompt in
            if prompt {
                let options = ["AXTrustedCheckOptionPrompt": true] as CFDictionary
                return AXIsProcessTrustedWithOptions(options)
            }
            return AXIsProcessTrusted()
        }
        self.secureInputChecker = secureInputChecker ?? {
            IsSecureEventInputEnabled()
        }
        self.wakeHandler = wakeHandler
        self.keyEventPoster = keyEventPoster
        self.eventPoster = eventPoster
        self.postWakeDelaySeconds = postWakeDelaySeconds
        self.keystrokeDelaySeconds = keystrokeDelaySeconds
    }

    public func isScreenLocked() -> Bool {
        screenLockChecker()
    }

    public func isAccessibilityTrusted(prompt: Bool = false) -> Bool {
        accessibilityChecker(prompt)
    }

    public func isSecureInputEnabled() -> Bool {
        secureInputChecker()
    }

    public func verifyTouchIDGateIfRequired(reason: String) -> Result<Void, Error> {
        let enabled: Bool
        do {
            enabled = try storage.isTouchIDGateEnabled()
        } catch {
            return .failure(error)
        }
        guard enabled else {
            return .success(())
        }
        switch touchIDGate.authenticate(reason: reason) {
        case .success:
            return .success(())
        case .failure(let error):
            return .failure(ScreenUnlockError.touchIDGateFailed(error.localizedDescription))
        }
    }

    public func wakeDisplay(caffeinatePath: String = "/usr/bin/caffeinate") {
        var assertionID: IOPMAssertionID = 0
        let reason = "MacBioUnlock wake display" as CFString
        let status = IOPMAssertionCreateWithName(
            kIOPMAssertionTypePreventUserIdleDisplaySleep as CFString,
            IOPMAssertionLevel(kIOPMAssertionLevelOn),
            reason,
            &assertionID
        )
        if status == kIOReturnSuccess {
            IOPMAssertionRelease(assertionID)
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: caffeinatePath)
        process.arguments = ["-u", "-t", "2"]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            // Do not call waitUntilExit() when process.run() fails (throws NSInvalidArgumentException).
        }
    }

    public func unlock(dryRun: Bool) -> Result<String, Error> {
        let locked = isScreenLocked()
        let secureInput = isSecureInputEnabled()
        if dryRun {
            return .success("dry-run: screenLocked=\(locked), secureInput=\(secureInput), skipped wakeDisplay and CGEvent password entry")
        }

        // Security invariant: never type login password via CGEvent when the desktop is unlocked.
        guard locked else {
            return .failure(ScreenUnlockError.screenNotLocked)
        }

        if rejectWhenSecureInputActive && secureInput {
            return .failure(ScreenUnlockError.secureInputActive)
        }

        guard isAccessibilityTrusted(prompt: false) else {
            return .failure(ScreenUnlockError.accessibilityPermissionMissing)
        }

        if enforceTouchIDOnRealUnlock {
            if case .failure(let err) = verifyTouchIDGateIfRequired(reason: "Authorize MacBioUnlock password entry") {
                return .failure(err)
            }
        }

        let password: String?
        do {
            password = try storage.loadLoginPassword()
        } catch {
            return .failure(error)
        }

        guard let password, !password.isEmpty else {
            return .failure(ScreenUnlockError.passwordNotConfigured)
        }

        var utf16Chars = Array(password.utf16)
        defer {
            for idx in utf16Chars.indices {
                utf16Chars[idx] = 0
            }
        }

        if let eventPoster {
            // Re-check right before typing: wakeHandler can take real wall-clock time, during which the
            // user may have unlocked the Mac themselves. Typing into an unlocked, now-focused app would
            // disclose the password as keystrokes instead of submitting it at the lock screen.
            wakeHandler?()
            guard screenLockChecker() else {
                return .failure(ScreenUnlockError.screenNotLocked)
            }
            do {
                try eventPoster(utf16Chars)
                return .success("unlocked: submitted login password via CGEvent (secureInput=\(secureInput))")
            } catch {
                return .failure(error)
            }
        }

        if let wakeHandler {
            wakeHandler()
        } else {
            wakeDisplay()
        }
        if postWakeDelaySeconds > 0 {
            Thread.sleep(forTimeInterval: postWakeDelaySeconds)
        }
        guard screenLockChecker() else {
            return .failure(ScreenUnlockError.screenNotLocked)
        }

        do {
            try typePasswordAndSubmit(&utf16Chars)
            return .success("unlocked: submitted login password via CGEvent (secureInput=\(secureInput))")
        } catch {
            return .failure(error)
        }
    }

    private func typePasswordAndSubmit(_ utf16Chars: inout [UInt16]) throws {
        if let keyEventPoster {
            for scalar in utf16Chars {
                try keyEventPoster(scalar, 0, true)
                try keyEventPoster(scalar, 0, false)
                if keystrokeDelaySeconds > 0 {
                    Thread.sleep(forTimeInterval: keystrokeDelaySeconds)
                }
            }
            let returnKeyCode: CGKeyCode = 0x24
            try keyEventPoster(nil, returnKeyCode, true)
            try keyEventPoster(nil, returnKeyCode, false)
            return
        }

        guard let source = CGEventSource(stateID: .hidSystemState) else {
            throw ScreenUnlockError.eventSourceCreationFailed
        }

        for scalar in utf16Chars {
            var char = scalar
            guard let keyDown = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: true),
                  let keyUp = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: false) else {
                throw ScreenUnlockError.eventSourceCreationFailed
            }
            // Clear modifier flags so Shift/Option held elsewhere cannot corrupt password characters.
            keyDown.flags = []
            keyUp.flags = []
            keyDown.keyboardSetUnicodeString(stringLength: 1, unicodeString: &char)
            keyUp.keyboardSetUnicodeString(stringLength: 1, unicodeString: &char)
            keyDown.post(tap: .cghidEventTap)
            keyUp.post(tap: .cghidEventTap)
            if keystrokeDelaySeconds > 0 {
                Thread.sleep(forTimeInterval: keystrokeDelaySeconds)
            }
        }

        let returnKeyCode: CGKeyCode = 0x24
        guard let enterDown = CGEvent(keyboardEventSource: source, virtualKey: returnKeyCode, keyDown: true),
              let enterUp = CGEvent(keyboardEventSource: source, virtualKey: returnKeyCode, keyDown: false) else {
            throw ScreenUnlockError.eventSourceCreationFailed
        }
        enterDown.flags = []
        enterUp.flags = []
        enterDown.post(tap: .cghidEventTap)
        enterUp.post(tap: .cghidEventTap)
    }
}

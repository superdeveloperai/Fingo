import Foundation
import OpenDirectory

/// Official OpenDirectory API; no password in process args. Shared by the GUI and the CLI so there is exactly
/// one way to accept a Mac login password into Fingo, and it is always verified first.
public enum LoginPasswordCheck {
    /// True only if `password` is the current user's real login password.
    /// Prevents storing a wrong password that would later cause failed-login attempts on the lock screen.
    public static func verify(_ password: String) -> Bool {
        do {
            let node = try ODNode(session: ODSession.default(), type: ODNodeType(kODNodeTypeAuthentication))
            let record = try node.record(withRecordType: kODRecordTypeUsers, name: NSUserName(), attributes: nil)
            try record.verifyPassword(password)
            return true
        } catch {
            return false
        }
    }
}

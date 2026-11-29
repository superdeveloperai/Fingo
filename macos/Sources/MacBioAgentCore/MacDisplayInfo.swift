import Foundation

/// Cosmetic description of this Mac, sent to the paired phone so it can draw the right device in the right
/// colour. Display-only: it is never part of any signature and never used for an access decision.
public struct MacDisplayInfo: Codable, Equatable, Sendable {
    /// "macbook-pro", "macbook-air", "imac", "mac-mini", "mac-studio", "mac-pro", "mac"
    public let family: String
    /// Marketing name, e.g. "MacBook Pro"
    public let name: String
    /// "space-black", "silver", "space-gray", "midnight", "starlight", "sky-blue", "gold", "blue", "green", "pink", "yellow", "orange", "purple", "unknown"
    public let color: String
    /// Representative body colour, "#RRGGBB"
    public let colorHex: String
    /// e.g. "Apple M3 Pro"
    public let chip: String?
    /// Short id (first 8 bytes of SHA-256, hex) of the picture of this Mac the phone may fetch once.
    public let iconId: String?

    public init(family: String, name: String, color: String, colorHex: String, chip: String? = nil, iconId: String? = nil) {
        self.family = family
        self.name = name
        self.color = color
        self.colorHex = colorHex
        self.chip = chip
        self.iconId = iconId
    }
}

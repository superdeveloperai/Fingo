import AppKit
// Usage: swift make-icon.swift <out.iconset>  — renders a squircle gradient with a lock.shield symbol.
let out = CommandLine.arguments[1]
try? FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
func render(_ px: Int) -> Data {
    let s = CGFloat(px)
    let img = NSImage(size: NSSize(width: s, height: s))
    img.lockFocus()
    let rect = NSRect(x: s*0.06, y: s*0.06, width: s*0.88, height: s*0.88)
    let path = NSBezierPath(roundedRect: rect, xRadius: s*0.2, yRadius: s*0.2)
    // Apple systemBlue -> systemIndigo, with a soft top highlight and hairline edge (glass feel).
    NSGradient(colors: [NSColor(calibratedRed: 0.04, green: 0.52, blue: 1.0, alpha: 1),
                        NSColor(calibratedRed: 0.37, green: 0.36, blue: 0.90, alpha: 1)])!.draw(in: path, angle: -90)
    NSGradient(colors: [NSColor.white.withAlphaComponent(0.30), NSColor.white.withAlphaComponent(0.0)])!.draw(in: path, angle: -90)
    NSColor.white.withAlphaComponent(0.35).setStroke(); path.lineWidth = max(1, s * 0.004); path.stroke()
    if let sym = NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)?
        .withSymbolConfiguration(.init(pointSize: s*0.5, weight: .semibold)) {
        let tinted = NSImage(size: sym.size, flipped: false) { r in
            sym.draw(in: r); NSColor.white.set(); r.fill(using: .sourceAtop); return true }
        let w = sym.size.width, h = sym.size.height
        tinted.draw(in: NSRect(x: (s-w)/2, y: (s-h)/2, width: w, height: h))
    }
    img.unlockFocus()
    let rep = NSBitmapImageRep(data: img.tiffRepresentation!)!
    return rep.representation(using: .png, properties: [:])!
}
let sizes: [(String, Int)] = [("16x16",16),("16x16@2x",32),("32x32",32),("32x32@2x",64),("128x128",128),("128x128@2x",256),("256x256",256),("256x256@2x",512),("512x512",512),("512x512@2x",1024)]
for (name, px) in sizes {
    try! render(px).write(to: URL(fileURLWithPath: "\(out)/icon_\(name).png"))
}

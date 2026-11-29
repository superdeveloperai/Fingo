import AppKit
import CryptoKit
import Foundation

/// Works out which Mac this is and what finish it has, entirely offline.
/// Model/family comes from `system_profiler`; the finish is read from the colour of the system's own icon for this
/// computer (the same artwork Finder and About This Mac show), then snapped to Apple's finish names.
public enum MacModelDetector {
    public static func detect() -> MacDisplayInfo {
        let hw = hardwareOverview()
        let name = hw.name ?? "Mac"
        let family = familyKey(for: name)
        let rgb = sampleBodyColor(family: family)
        let (color, hex) = classify(rgb)
        return MacDisplayInfo(family: family, name: name, color: color, colorHex: hex, chip: hw.chip)
    }

    /// Same as `detect()`, plus the system's own picture of this Mac (what Finder / About This Mac show) as PNG.
    /// The picture is never bundled or downloaded: it is read from this Mac and sent only to a phone you paired.
    public static func detectWithIcon() -> (MacDisplayInfo, Data?) {
        let base = detect()
        guard let png = renderIconPNG() else { return (base, nil) }
        let info = MacDisplayInfo(family: base.family, name: base.name, color: base.color, colorHex: base.colorHex,
                                  chip: base.chip, iconId: iconId(for: png))
        return (info, png)
    }

    public static func iconId(for png: Data) -> String {
        SHA256.hash(data: png).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    /// Picture of this Mac (front-on, as Finder / About This Mac / Find My show it) with a wallpaper on its screen.
    public static func renderIconPNG(pixels px: Int = 224) -> Data? {
        let big = 512
        guard let icon = NSImage(named: NSImage.computerName), let rep = makeRep(big) else { return nil }
        draw(into: rep) { icon.draw(in: NSRect(x: 0, y: 0, width: big, height: big)) }
        paintWallpaperOnScreen(of: rep)
        guard let out = makeRep(px) else { return nil }
        let src = NSImage(size: NSSize(width: big, height: big))
        src.addRepresentation(rep)
        draw(into: out) {
            NSGraphicsContext.current?.imageInterpolation = .high
            src.draw(in: NSRect(x: 0, y: 0, width: px, height: px))
        }
        return out.representation(using: .png, properties: [:])
    }

    private static func makeRep(_ px: Int) -> NSBitmapImageRep? {
        NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                         hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: px * 4, bitsPerPixel: 32)
    }

    private static func draw(into rep: NSBitmapImageRep, _ body: () -> Void) {
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        NSColor.clear.set(); NSRect(x: 0, y: 0, width: rep.pixelsWide, height: rep.pixelsHigh).fill()
        body()
        NSGraphicsContext.restoreGraphicsState()
    }

    /// The system picture shows a plain blue screen. Find that screen (largest blue region), keep the bezel and
    /// notch untouched, and replace only the blue pixels with a wallpaper.
    private static func paintWallpaperOnScreen(of rep: NSBitmapImageRep) {
        guard let data = rep.bitmapData else { return }
        let w = rep.pixelsWide, h = rep.pixelsHigh, rowBytes = rep.bytesPerRow
        func isScreen(_ x: Int, _ y: Int) -> Bool {
            let o = y * rowBytes + x * 4
            let r = Double(data[o]) / 255, g = Double(data[o + 1]) / 255, b = Double(data[o + 2]) / 255
            guard data[o + 3] > 200 else { return false }
            let mx = max(r, g, b), mn = min(r, g, b)
            guard mx > 0.45, mx - mn > 0.25, b >= mx - 0.001 else { return false }     // blue-dominant, saturated, bright
            let hue = (r == mx) ? 0 : (g == mx ? 120 + 60 * (b - r) / (mx - mn) : 240 + 60 * (r - g) / (mx - mn))
            return hue > 190 && hue < 235
        }
        // Seed: scan the middle band for a screen pixel, then flood-fill (iterative).
        var seed: (Int, Int)?
        outer: for y in stride(from: h / 3, to: h * 2 / 3, by: 6) { for x in stride(from: w / 4, to: w * 3 / 4, by: 6) where isScreen(x, y) { seed = (x, y); break outer } }
        guard let (sx, sy) = seed else { return }   // desktops without a display: leave the picture as is
        var visited = [Bool](repeating: false, count: w * h)
        var stack = [(sx, sy)]
        var members: [Int] = []
        var minX = w, maxX = 0, minY = h, maxY = 0
        while let (x, y) = stack.popLast() {
            if x < 0 || y < 0 || x >= w || y >= h || visited[y * w + x] || !isScreen(x, y) { continue }
            visited[y * w + x] = true
            members.append(y * w + x)
            minX = min(minX, x); maxX = max(maxX, x); minY = min(minY, y); maxY = max(maxY, y)
            stack.append((x + 1, y)); stack.append((x - 1, y)); stack.append((x, y + 1)); stack.append((x, y - 1))
        }
        let bw = maxX - minX + 1, bh = maxY - minY + 1
        guard members.count > 2000, bw > 40, bh > 30, let wp = makeRep(max(bw, bh)) else { return }
        // Wallpaper rendered at the screen's aspect: draw a wide wallpaper and take the matching crop.
        draw(into: wp) { wallpaperImage(size: NSSize(width: wp.pixelsWide, height: wp.pixelsHigh)).draw(in: NSRect(x: 0, y: 0, width: wp.pixelsWide, height: wp.pixelsHigh)) }
        guard let wd = wp.bitmapData else { return }
        let ws = wp.bytesPerRow
        for idx in members {
            let x = idx % w, y = idx / w
            let u = Double(x - minX) / Double(bw), v = Double(y - minY) / Double(bh)
            let wx = min(wp.pixelsWide - 1, Int(u * Double(wp.pixelsWide))), wy = min(wp.pixelsHigh - 1, Int(v * Double(wp.pixelsHigh)))
            let o = y * rowBytes + x * 4, q = wy * ws + wx * 4
            data[o] = wd[q]; data[o + 1] = wd[q + 1]; data[o + 2] = wd[q + 2]
        }
    }

    /// Soft macOS-style wallpaper: slate-blue to cream base with flowing gold, cream and deep-blue ribbons.
    private static func wallpaperImage(size: NSSize) -> NSImage {
        NSImage(size: size, flipped: false) { r in
            let w = r.width, h = r.height
            NSGradient(colors: [NSColor(calibratedRed: 0.36, green: 0.45, blue: 0.62, alpha: 1),
                                NSColor(calibratedRed: 0.93, green: 0.86, blue: 0.72, alpha: 1)])!.draw(in: r, angle: -35)
            func ribbon(_ y0: CGFloat, _ y1: CGFloat, _ thick: CGFloat, _ c0: NSColor, _ c1: NSColor, _ bend: CGFloat) {
                let p = NSBezierPath()
                p.move(to: NSPoint(x: -0.1 * w, y: y0 * h))
                p.curve(to: NSPoint(x: 1.1 * w, y: y1 * h), controlPoint1: NSPoint(x: 0.30 * w, y: (y0 + bend) * h), controlPoint2: NSPoint(x: 0.65 * w, y: (y1 - bend) * h))
                p.line(to: NSPoint(x: 1.1 * w, y: (y1 + thick) * h))
                p.curve(to: NSPoint(x: -0.1 * w, y: (y0 + thick) * h), controlPoint1: NSPoint(x: 0.65 * w, y: (y1 - bend + thick * 1.4) * h), controlPoint2: NSPoint(x: 0.30 * w, y: (y0 + bend + thick * 0.6) * h))
                p.close()
                NSGradient(colors: [c0, c1])!.draw(in: p, angle: 60)
            }
            ribbon(0.05, 0.62, 0.34, NSColor(calibratedRed: 0.89, green: 0.70, blue: 0.36, alpha: 0.95), NSColor(calibratedRed: 0.98, green: 0.92, blue: 0.80, alpha: 0.9), 0.35)
            ribbon(0.18, 0.85, 0.22, NSColor(calibratedWhite: 1.0, alpha: 0.80), NSColor(calibratedRed: 0.96, green: 0.88, blue: 0.70, alpha: 0.55), 0.30)
            ribbon(-0.10, 0.30, 0.30, NSColor(calibratedRed: 0.16, green: 0.22, blue: 0.40, alpha: 0.95), NSColor(calibratedRed: 0.42, green: 0.50, blue: 0.68, alpha: 0.85), 0.45)
            ribbon(0.45, 1.05, 0.18, NSColor(calibratedRed: 0.62, green: 0.68, blue: 0.80, alpha: 0.70), NSColor(calibratedWhite: 1.0, alpha: 0.35), 0.25)
            return true
        }
    }

    // MARK: model

    static func familyKey(for name: String) -> String {
        let n = name.lowercased()
        if n.contains("macbook pro") { return "macbook-pro" }
        if n.contains("macbook air") { return "macbook-air" }
        if n.contains("macbook") { return "macbook-air" }
        if n.contains("imac") { return "imac" }
        if n.contains("mac mini") { return "mac-mini" }
        if n.contains("mac studio") { return "mac-studio" }
        if n.contains("mac pro") { return "mac-pro" }
        return "mac"
    }

    private static func hardwareOverview() -> (name: String?, chip: String?) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/system_profiler")
        p.arguments = ["SPHardwareDataType", "-json"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = Pipe()
        do { try p.run() } catch { return (nil, nil) }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let items = root["SPHardwareDataType"] as? [[String: Any]], let first = items.first
        else { return (nil, nil) }
        return (first["machine_name"] as? String, first["chip_type"] as? String ?? first["cpu_type"] as? String)
    }

    // MARK: colour

    /// Average colour of the part of the icon that shows the enclosure (not the screen).
    static func sampleBodyColor(family: String) -> (r: Double, g: Double, b: Double)? {
        guard let icon = NSImage(named: NSImage.computerName) else { return nil }
        let px = 256
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)
        else { return nil }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        icon.draw(in: NSRect(x: 0, y: 0, width: px, height: px))
        NSGraphicsContext.restoreGraphicsState()

        func pixel(_ x: Int, _ y: Int) -> (Double, Double, Double, Double)? {
            guard let c = rep.colorAt(x: x, y: y)?.usingColorSpace(.deviceRGB) else { return nil }
            return (Double(c.redComponent), Double(c.greenComponent), Double(c.blueComponent), Double(c.alphaComponent))
        }
        // Opaque bounding box
        var minX = px, maxX = 0, minY = px, maxY = 0
        for y in 0..<px { for x in 0..<px {
            if let p = pixel(x, y), p.3 > 0.9 { minX = min(minX, x); maxX = max(maxX, x); minY = min(minY, y); maxY = max(maxY, y) }
        } }
        guard maxX > minX, maxY > minY else { return nil }
        let w = Double(maxX - minX), h = Double(maxY - minY)

        let (rows, cols): (ClosedRange<Double>, ClosedRange<Double>)
        switch family {
        case "macbook-pro", "macbook-air": (rows, cols) = (0.90...0.98, 0.20...0.80)   // base under the screen
        case "imac": (rows, cols) = (0.78...0.95, 0.38...0.62)                         // chin + stand
        default: (rows, cols) = (0.35...0.90, 0.20...0.80)                              // box
        }
        var sr = 0.0, sg = 0.0, sb = 0.0, n = 0.0
        let y0 = minY + Int(h * rows.lowerBound), y1 = minY + Int(h * rows.upperBound)
        let x0 = minX + Int(w * cols.lowerBound), x1 = minX + Int(w * cols.upperBound)
        for y in y0...max(y0, y1) { for x in x0...max(x0, x1) {
            if let p = pixel(x, y), p.3 > 0.9 { sr += p.0; sg += p.1; sb += p.2; n += 1 }
        } }
        guard n > 0 else { return nil }
        return (sr / n, sg / n, sb / n)
    }

    /// Snap a sampled colour to Apple's finish names and a canonical hex.
    static func classify(_ rgb: (r: Double, g: Double, b: Double)?) -> (String, String) {
        guard let rgb else { return ("unknown", "#8E8E93") }
        let c = NSColor(deviceRed: rgb.r, green: rgb.g, blue: rgb.b, alpha: 1)
        var h: CGFloat = 0, s: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        c.getHue(&h, saturation: &s, brightness: &b, alpha: &a)
        let hue = Double(h) * 360, sat = Double(s), bri = Double(b)

        if sat < 0.10 {
            if bri < 0.30 { return ("space-black", "#2E2E30") }
            if bri < 0.62 { return ("space-gray", "#7D7E80") }
            return ("silver", "#E3E4E5")
        }
        if hue >= 195 && hue < 260 {
            if bri < 0.42 { return ("midnight", "#2E3A52") }
            return sat < 0.35 ? ("sky-blue", "#8DB4D6") : ("blue", "#3B6FE0")
        }
        if hue >= 15 && hue < 60 {
            if sat < 0.30 { return bri > 0.88 ? ("starlight", "#F0E4D0") : ("gold", "#E3C9A8") }
            return hue < 38 ? ("orange", "#F28C28") : ("yellow", "#F4C430")
        }
        if hue >= 75 && hue < 170 { return ("green", "#4CB782") }
        if hue >= 260 && hue < 320 { return ("purple", "#8E6BD8") }
        if hue >= 320 || hue < 15 { return ("pink", "#E58BA3") }
        return ("unknown", "#8E8E93")
    }
}

import AppKit
import Combine
import Foundation
import MacBioAgentCore
import OpenDirectory
import ServiceManagement
import SwiftUI

// MARK: - App

final class MenuBarAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        Task { @MainActor in
            StatusController.shared = StatusController(holder: ControllerHolder.shared)
            // Handy for documentation screenshots: `open Fingo.app --args --show-settings`
            let args = CommandLine.arguments
            if args.contains("--show-settings") { SettingsWindow.show() }
            if args.contains("--show-setup") { SetupWindow.show() }
            if args.contains("--show-popover") {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                StatusController.shared?.open()
            }
            if !UserDefaults.standard.bool(forKey: "onboardingDone") {
                SetupWindow.show()
            } else {
                // Already set up: if macOS permissions were revoked, bring the guide back.
                // Give Bluetooth/Accessibility a few seconds to report before deciding anything is missing,
                // and check twice so a slow start never raises a false alarm.
                for _ in 0..<2 {
                    try? await Task.sleep(nanoseconds: 3_000_000_000)
                    ControllerHolder.shared.controller?.refreshAll()
                }
                if let c = ControllerHolder.shared.controller {
                    let btMissing = (c.bluetoothAuthState == .denied || c.bluetoothAuthState == .restricted)
                    if btMissing || !c.accessibilityGranted { SetupWindow.show() }
                }
            }
        }
    }
}

/// The first-run window is created directly (SwiftUI does not auto-open scenes for menu-bar-only apps).
@MainActor
enum SetupWindow {
    private static var window: NSWindow?

    static func show() {
        if window == nil {
            let host = NSHostingController(rootView: SetupWindowRoot(holder: ControllerHolder.shared))
            let w = NSWindow(contentViewController: host)
            w.styleMask = [.titled, .closable, .fullSizeContentView]
            w.titleVisibility = .hidden
            w.titlebarAppearsTransparent = true
            w.isMovableByWindowBackground = true
            w.isReleasedWhenClosed = false
            w.isOpaque = false
            w.backgroundColor = .clear
            w.appearance = NSAppearance(named: .darkAqua)
            w.setContentSize(NSSize(width: 600, height: 680))
            w.center()
            window = w
        }
        StatusController.shared?.close()
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    static func close() { window?.close() }
}

@main
struct MacBioMenuBarApp: App {
    @NSApplicationDelegateAdaptor(MenuBarAppDelegate.self) private var appDelegate
    // The menu-bar item and its popover are native AppKit (see StatusController); SwiftUI needs one scene.
    var body: some Scene { Settings { EmptyView() } }
}

/// Native menu-bar item + popover: opens right under the icon with the system arrow and rounded corners.
@MainActor
final class StatusController: NSObject {
    static var shared: StatusController?
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let popover = NSPopover()
    private var bag = Set<AnyCancellable>()

    init(holder: ControllerHolder) {
        super.init()
        let host = NSHostingController(rootView: PopoverRoot(holder: holder))
        host.sizingOptions = .preferredContentSize
        popover.contentViewController = host
        popover.behavior = .transient
        popover.animates = true
        popover.appearance = NSAppearance(named: .darkAqua)
        if let button = item.button {
            button.target = self
            button.action = #selector(toggle(_:))
            button.setAccessibilityLabel("Fingo")
            button.toolTip = "Fingo"
        }
        setSymbol(holder.menuBarSymbol)
        holder.objectWillChange.sink { [weak self, weak holder] _ in
            DispatchQueue.main.async { if let h = holder { self?.setSymbol(h.menuBarSymbol) } }
        }.store(in: &bag)
    }

    private func setSymbol(_ name: String) {
        guard let button = item.button else { return }
        let img = NSImage(systemSymbolName: name, accessibilityDescription: "Fingo")
        img?.isTemplate = true
        button.image = img
    }

    @objc private func toggle(_ sender: Any?) {
        if popover.isShown { close(); return }
        guard let button = item.button else { return }
        NSApp.activate(ignoringOtherApps: true)
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
    }

    func close() { popover.performClose(nil) }

    func open() {
        guard !popover.isShown, let button = item.button else { return }
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
    }
}

private struct PopoverRoot: View {
    @ObservedObject var holder: ControllerHolder
    var body: some View {
        Group {
            if let controller = holder.controller {
                PopoverView(controller: controller, info: holder.macInfo, picture: holder.macPicture, accent: holder.accent)
            } else {
                StartupErrorView(message: holder.startupError ?? "Unknown error")
            }
        }
        .frame(width: 340)
        .background { DarkGlass(tint: holder.accent) }
        .tint(holder.accent)
    }
}

extension AgentController {
    /// Turns phone-unlock on/off and remembers the choice. Turning on still enforces every safety check
    /// (password stored, Accessibility granted, Touch ID gate); the saved choice is only restored if they pass.
    @MainActor @discardableResult
    func setRealUnlock(_ on: Bool) -> Bool {
        let ok = setDryRun(!on)
        if ok { UserDefaults.standard.set(on, forKey: "realUnlockEnabled") }
        return ok
    }
}

/// Owns the controller and keeps the menu-bar icon in sync with its state.
@MainActor
final class ControllerHolder: ObservableObject {
    static let shared = ControllerHolder()
    @Published private(set) var controller: AgentController?
    @Published private(set) var startupError: String?
    @Published private(set) var macInfo: MacDisplayInfo?
    @Published private(set) var macPicture: NSImage?

    /// Accent that follows this Mac's finish (nil = system accent).
    var accent: Color? { MacFinish.accent(macInfo?.color) }
    private var bag: AnyCancellable?

    init() {
        do {
            let ctrl = try AgentController(
                storage: KeychainHelper(),
                auditURL: SecurityAuditLogger.defaultAuditURL(),
                logURL: AgentLogSink.defaultLogURL(),
                mirrorToStdout: false,
                requireRSSIDefault: true
            )
            ctrl.startBLE()
            controller = ctrl
            // Work out this Mac's model and colour in the background and share it with the phone.
            Task.detached(priority: .utility) { [weak self] in
                let (info, icon) = MacModelDetector.detectWithIcon()
                await MainActor.run {
                    ctrl.setMacInfo(info, icon: icon)
                    self?.macInfo = info
                    self?.macPicture = icon.flatMap { NSImage(data: $0) }
                }
            }
            // Restore the user's saved choice (fails safe to dry-run if any check no longer passes).
            if UserDefaults.standard.bool(forKey: "realUnlockEnabled") { _ = ctrl.setRealUnlock(true) }
            bag = ctrl.objectWillChange.sink { [weak self] _ in
                DispatchQueue.main.async { self?.objectWillChange.send() }
            }
        } catch {
            startupError = error.localizedDescription
        }
    }

    var menuBarSymbol: String {
        guard let c = controller else { return "exclamationmark.triangle" }
        if !c.dryRun { return c.isAdvertising ? "touchid" : "touchid.slash" }
        return "touchid"
    }
}

// MARK: - Liquid Glass kit (official SwiftUI APIs, macOS 26+, with material fallback)

private extension View {
    /// Apple container shape: corners are concentric with the enclosing panel (never below `cornerRadius`).
    @ViewBuilder func glassPanel(cornerRadius: CGFloat = 20, tint: Color? = nil) -> some View {
        if #available(macOS 26.0, *) {
            self.glassEffect(
                tint.map { Glass.regular.tint($0) } ?? .regular,
                in: ConcentricRectangle(corners: .concentric(minimum: .fixed(cornerRadius)), isUniform: true)
            )
        } else {
            self.background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
        }
    }

    /// Outer container whose radius inner panels measure themselves against.
    func glassContainer(radius: CGFloat) -> some View {
        modifier(ContainerShapeModifier(radius: radius))
    }

    @ViewBuilder func primaryAction() -> some View {
        if #available(macOS 26.0, *) {
            self.buttonStyle(.glassProminent).buttonBorderShape(.capsule)
        } else {
            self.buttonStyle(.borderedProminent).buttonBorderShape(.capsule)
        }
    }

    @ViewBuilder func secondaryAction() -> some View {
        if #available(macOS 26.0, *) {
            self.buttonStyle(.glass).buttonBorderShape(.capsule)
        } else {
            self.buttonStyle(.bordered).buttonBorderShape(.capsule)
        }
    }
}

private struct ContainerShapeModifier: ViewModifier {
    let radius: CGFloat
    func body(content: Content) -> some View {
        if #available(macOS 26.0, *) {
            content.containerShape(RoundedRectangle(cornerRadius: radius, style: .continuous))
        } else {
            content
        }
    }
}

/// Groups nearby glass surfaces so they blend and share one backdrop sample.
private struct GlassGroup<Content: View>: View {
    var spacing: CGFloat = 14
    @ViewBuilder var content: Content
    var body: some View {
        if #available(macOS 26.0, *) {
            GlassEffectContainer(spacing: spacing) { content }
        } else {
            content
        }
    }
}

/// Soft colour field that gives the glass something to refract.
/// Dark, clear Liquid Glass: the real glass plus a quiet dark scrim, so whatever is behind the window never shows
/// through as noise.
private struct DarkGlass: View {
    var tint: Color? = nil
    var body: some View {
        ZStack {
            GlassSurface(tint: tint)
            Color.black.opacity(0.52)
        }
        .ignoresSafeArea()
    }
}

/// Real Liquid Glass behind a whole window/popover (`NSGlassEffectView`, macOS 26+); frosted vibrancy on older macOS.
/// It picks up whatever is behind the window, which is what makes the glass look liquid and frosty.
private struct GlassSurface: NSViewRepresentable {
    var tint: Color? = nil

    func makeNSView(context: Context) -> NSView {
        if #available(macOS 26.0, *) {
            let v = NSGlassEffectView()
            v.style = .regular
            v.cornerRadius = 0
            v.tintColor = tint.map { NSColor($0).withAlphaComponent(0.14) }
            return v
        }
        let v = NSVisualEffectView()
        v.material = .hudWindow
        v.blendingMode = .behindWindow
        v.state = .active
        return v
    }

    func updateNSView(_ view: NSView, context: Context) {
        if #available(macOS 26.0, *), let g = view as? NSGlassEffectView {
            g.tintColor = tint.map { NSColor($0).withAlphaComponent(0.14) }
        }
    }
}

private struct Card<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glassPanel(cornerRadius: 20)
    }
}

// MARK: - Login password check (official OpenDirectory API; no password in process args)

enum LoginPasswordCheck {
    /// True only if `password` is the current user's real login password.
    /// Prevents storing a wrong password that would later cause failed-login attempts on the lock screen.
    static func verify(_ password: String) -> Bool {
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

// MARK: - Setup window

private struct SetupWindowRoot: View {
    @ObservedObject var holder: ControllerHolder
    @AppStorage("onboardingDone") private var onboardingDone = false

    var body: some View {
        Group {
            if let controller = holder.controller {
                OnboardingView(controller: controller, info: holder.macInfo, picture: holder.macPicture, onFinish: {
                    onboardingDone = true
                    SetupWindow.close()
                })
            } else {
                StartupErrorView(message: holder.startupError ?? "Unknown error")
                    .padding(40)
            }
        }
        .frame(width: 600, height: 680)
        .background { DarkGlass(tint: holder.accent) }
        .tint(holder.accent)
    }
}

private enum Stage: Int, CaseIterable {
    case welcome, bluetooth, accessibility, pair, password, done
}

private struct OnboardingView: View {
    @ObservedObject var controller: AgentController
    var info: MacDisplayInfo?
    var picture: NSImage?
    var onFinish: () -> Void

    @State private var stage: Stage = UserDefaults.standard.bool(forKey: "onboardingDone") ? .bluetooth : .welcome
    @State private var launchAtLogin = (SMAppService.mainApp.status == .enabled)
    @State private var password = ""
    @State private var requireTouchID = false
    @State private var passwordError: String?
    @State private var passwordSaved = false
    @State private var skippedPassword = false
    @State private var saving = false
    private let tick = Timer.publish(every: 0.5, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(spacing: 0) {
            progress.padding(.top, 34)
            Spacer(minLength: 8)
            GlassGroup {
                Group {
                    switch stage {
                    case .welcome: welcome
                    case .bluetooth: bluetooth
                    case .accessibility: accessibility
                    case .pair: pair
                    case .password: passwordStep
                    case .done: done
                    }
                }
                .padding(32)
                .frame(maxWidth: .infinity)
                .glassPanel(cornerRadius: 36)
                .glassContainer(radius: 36)
                .padding(.horizontal, 24)
            }
            Spacer(minLength: 8)
            statusStrip.padding(.bottom, 8)
            Text("Everything stays on this Mac and your phone.")
                .font(.footnote).foregroundStyle(.secondary).padding(.bottom, 20)
        }
        .onAppear { enter(stage) }
        .onChange(of: stage) { _, new in enter(new) }
        .onReceive(tick) { _ in
            controller.refreshAll()
            advanceIfSatisfied()
        }
        .animation(.smooth(duration: 0.35), value: stage)
    }

    // MARK: progress

    private var progress: some View {
        HStack(spacing: 8) {
            ForEach(Stage.allCases.dropFirst().dropLast(), id: \.rawValue) { s in
                Capsule()
                    .fill(s.rawValue <= stage.rawValue && stage != .welcome ? Color.accentColor : Color.white.opacity(0.22))
                    .frame(width: 34, height: 5)
            }
        }
        .opacity(stage == .welcome || stage == .done ? 0 : 1)
    }

    /// Live view of what the app currently sees, so it is never a mystery why a step hasn't moved on.
    private var statusStrip: some View {
        HStack(spacing: 14) {
            chip("Bluetooth", ok: controller.bluetoothAuthState == .allowedAlways)
            chip("Accessibility", ok: controller.accessibilityGranted)
            chip("Phone", ok: !controller.pairedDevices.isEmpty)
            chip("Password", ok: controller.passwordConfigured)
        }
        .font(.caption)
        .padding(.horizontal, 14).padding(.vertical, 8)
        .glassPanel(cornerRadius: 14)
        .opacity(stage == .welcome ? 0 : 1)
    }

    private func chip(_ title: String, ok: Bool) -> some View {
        Label(title, systemImage: ok ? "checkmark.circle.fill" : "circle.dashed")
            .foregroundStyle(ok ? Color.green : Color.secondary)
    }

    /// Entering a step: if its permission is missing, trigger the macOS prompt and open the right Settings pane.
    private func enter(_ s: Stage) {
        switch s {
        case .bluetooth:
            guard controller.bluetoothAuthState != .allowedAlways else { return }
            controller.startBLE() // makes macOS show its Bluetooth prompt
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                if controller.bluetoothAuthState != .allowedAlways { openPane("Privacy_Bluetooth") }
            }
        case .accessibility:
            guard !controller.accessibilityGranted else { return }
            controller.requestAccessibilityPrompt() // system prompt with an "Open System Settings" button
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                if !controller.accessibilityGranted { openPane("Privacy_Accessibility") }
            }
        default: break
        }
    }

    private func advanceIfSatisfied() {
        switch stage {
        case .bluetooth where controller.bluetoothAuthState == .allowedAlways: stage = .accessibility
        case .accessibility where controller.accessibilityGranted: stage = .pair
        case .pair where !controller.pairedDevices.isEmpty:
            controller.stopPairing()
            stage = .password
        case .password where passwordSaved || skippedPassword || controller.passwordConfigured && !controller.dryRun:
            stage = .done
        default: break
        }
    }

    // MARK: stages

    private var welcome: some View {
        VStack(spacing: 18) {
            MacBubble(picture: picture, size: 132)
            Text("Unlock your Mac with your fingerprint")
                .font(.largeTitle.weight(.semibold)).multilineTextAlignment(.center)
            Text("Pair your Android phone once. After that, a fingerprint on your phone unlocks this Mac when it's close by.")
                .font(.title3).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Button("Get started") { stage = .bluetooth }
                .primaryAction().controlSize(.extraLarge).padding(.top, 8)
        }
    }

    private var bluetooth: some View {
        StageLayout(
            symbol: "antenna.radiowaves.left.and.right", title: "Allow Bluetooth",
            detail: "Your phone talks to this Mac over Bluetooth Low Energy. Nothing is sent over the internet."
        ) {
            VStack(alignment: .leading, spacing: 6) {
                Text("1. Click **Allow** when macOS asks, or turn **Fingo** on in the Bluetooth list.")
                Text("2. This page continues by itself the moment it's allowed.").foregroundStyle(.secondary)
            }
            .font(.callout)
            HStack {
                Button("Open Bluetooth Settings") { openPane("Privacy_Bluetooth") }.primaryAction().controlSize(.large)
                Button("Ask again") { controller.startBLE() }.secondaryAction().controlSize(.large)
            }
        }
    }

    private var accessibility: some View {
        StageLayout(
            symbol: "hand.tap.fill", title: "Allow Accessibility",
            detail: "macOS only lets apps type on the lock screen after you allow Accessibility. Fingo uses it for one thing: typing your password after your fingerprint is confirmed."
        ) {
            VStack(alignment: .leading, spacing: 6) {
                Text("1. Settings opens automatically — find **Fingo** in the list.")
                Text("2. Turn the switch **on** (it may ask for your password or Touch ID).")
                Text("3. Not in the list? Click **+**, then choose the app below.")
                Text("This page continues by itself the moment it's allowed.")
                    .foregroundStyle(.secondary)
            }
            .font(.callout)
            HStack {
                Button("Open Accessibility Settings") {
                    controller.requestAccessibilityPrompt()
                    openPane("Privacy_Accessibility")
                }
                .primaryAction().controlSize(.large)
                Button("Show app in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([Bundle.main.bundleURL])
                }
                .secondaryAction().controlSize(.large)
            }
        }
    }

    private var pair: some View {
        StageLayout(
            symbol: "iphone.gen3.radiowaves.left.and.right", title: "Pair your phone",
            detail: "On your Android phone open Fingo, tap Find my Mac, choose this Mac, and type this code."
        ) {
            if controller.isPairingActive, let code = controller.pairingCode {
                Text(code)
                    .font(.system(size: 54, weight: .semibold).monospacedDigit())
                    .contentTransition(.numericText())
                    .tracking(8).textSelection(.enabled)
                    .spokenCode(code)
                    .padding(.horizontal, 28).padding(.vertical, 12)
                    .glassPanel(cornerRadius: 20, tint: .accentColor.opacity(0.25))
                Text("Expires in \(countdown(controller.pairingRemainingSeconds))")
                    .font(.callout.monospacedDigit()).foregroundStyle(.secondary)
            } else if let until = controller.pairingLockedUntil, until > Date() {
                Label("Too many wrong codes. Try again at \(until.formatted(date: .omitted, time: .shortened)).",
                      systemImage: "exclamationmark.lock.fill").foregroundStyle(.red)
            } else {
                Button("Show pairing code") {
                    controller.startPairing(ttlSeconds: ProtocolConstants.defaultPairingTTLSeconds)
                }
                .primaryAction().controlSize(.large)
            }
            Button("I'll do this later") { skippedPairingGoNext() }.buttonStyle(.plain).font(.callout).foregroundStyle(.secondary)
        }
        .onAppear {
            if !controller.isPairingActive && controller.pairedDevices.isEmpty {
                controller.startPairing(ttlSeconds: ProtocolConstants.defaultPairingTTLSeconds)
            }
        }
    }

    private var passwordStep: some View {
        StageLayout(
            symbol: "key.fill", title: "Add your Mac password",
            detail: "Needed so your fingerprint can sign you in. It's kept only in this Mac's Keychain and typed only while the screen is locked and your phone confirms your fingerprint."
        ) {
            if passwordSaved {
                Label("Password saved and checked", systemImage: "checkmark.circle.fill")
                    .font(.headline).foregroundStyle(.green)
            } else {
                SecureField("Mac login password", text: $password)
                    .textFieldStyle(.plain)
                    .padding(.horizontal, 14).padding(.vertical, 11)
                    .glassPanel(cornerRadius: 14)
                    .frame(maxWidth: 360)
                    .onSubmit { savePassword() }
                Toggle("Also ask for Touch ID on this Mac", isOn: $requireTouchID)
                    .toggleStyle(.switch).frame(maxWidth: 360)
                if let passwordError {
                    Label(passwordError, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout).foregroundStyle(.orange).multilineTextAlignment(.center)
                }
                Button(saving ? "Checking…" : "Save and turn on") { savePassword() }
                    .primaryAction().controlSize(.large)
                    .disabled(password.isEmpty || saving)
                Button("Skip for now — pair only, no unlocking") {
                    skippedPassword = true
                }
                .buttonStyle(.plain).font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    private var done: some View {
        VStack(spacing: 18) {
            Image(systemName: controller.dryRun ? "checkmark.shield.fill" : "lock.open.fill")
                .font(.system(size: 64)).foregroundStyle(.green)
                .symbolRenderingMode(.hierarchical)
                .accessibilityHidden(true)
            Text("You're all set").font(.largeTitle.weight(.semibold))
            VStack(alignment: .leading, spacing: 10) {
                Row("Bluetooth", ok: controller.bluetoothAuthState == .allowedAlways)
                Row("Accessibility", ok: controller.accessibilityGranted)
                Row("Phone paired", ok: !controller.pairedDevices.isEmpty)
                Row(controller.dryRun ? "Unlock is off (checks only)" : "Unlock with your phone is on",
                    ok: !controller.dryRun && controller.passwordConfigured)
            }
            .padding(16).frame(maxWidth: .infinity, alignment: .leading).glassPanel(cornerRadius: 18)
            Text("Lock your Mac, then open Fingo on your phone and tap the lock.")
                .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Toggle("Start Fingo when I log in", isOn: $launchAtLogin)
                .toggleStyle(.switch)
                .onChange(of: launchAtLogin) { _, on in
                    do { on ? try SMAppService.mainApp.register() : try SMAppService.mainApp.unregister() }
                    catch { launchAtLogin = (SMAppService.mainApp.status == .enabled) }
                }
            Button("Finish", action: onFinish).primaryAction().controlSize(.extraLarge)
        }
    }

    // MARK: actions

    private func skippedPairingGoNext() {
        controller.stopPairing()
        stage = .password
    }

    private func savePassword() {
        guard !password.isEmpty, !saving else { return }
        saving = true
        passwordError = nil
        let candidate = password
        DispatchQueue.global(qos: .userInitiated).async {
            let valid = LoginPasswordCheck.verify(candidate)
            DispatchQueue.main.async {
                saving = false
                guard valid else {
                    passwordError = "That isn't your Mac login password. Check it and try again."
                    return
                }
                let saved = controller.saveLoginPassword(candidate, requireTouchID: requireTouchID)
                password = ""
                guard saved else {
                    passwordError = controller.statusBanner ?? "Couldn't save the password to the Keychain."
                    return
                }
                if controller.setRealUnlock(true) {
                    passwordSaved = true
                } else {
                    passwordError = controller.statusBanner ?? "Saved, but unlocking couldn't be turned on yet."
                }
            }
        }
    }

    private func openPane(_ pane: String) {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?\(pane)") {
            NSWorkspace.shared.open(url)
        }
    }

    private func countdown(_ s: Int) -> String {
        String(format: "%d:%02d", max(0, s) / 60, max(0, s) % 60)
    }
}

private extension View {
    /// Looping/bouncing symbol effects are skipped when the user turned on Reduce Motion.
    @ViewBuilder func motionSafe<V: View>(_ reduce: Bool, _ effect: (Self) -> V) -> some View {
        if reduce { self } else { effect(self) }
    }

    /// "123456" is read by VoiceOver digit by digit.
    func spokenCode(_ code: String) -> some View {
        accessibilityLabel("Pairing code, " + code.map(String.init).joined(separator: " "))
    }
}

private struct StageLayout<Actions: View>: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let symbol: String
    let title: String
    let detail: String
    @ViewBuilder var actions: Actions
    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: symbol).font(.system(size: 50)).foregroundStyle(.tint).symbolRenderingMode(.hierarchical)
                .motionSafe(reduceMotion) { $0.symbolEffect(.pulse, options: .repeating) }
                .accessibilityHidden(true)
            Text(title).font(.title.weight(.semibold))
            Text(detail).font(.body).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            actions
        }
    }
}

private struct Row: View {
    let text: String
    let ok: Bool
    init(_ text: String, ok: Bool) { self.text = text; self.ok = ok }
    var body: some View {
        Label(text, systemImage: ok ? "checkmark.circle.fill" : "circle.dashed")
            .foregroundStyle(ok ? Color.primary : Color.secondary)
    }
}

private struct StartupErrorView: View {
    let message: String
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Fingo couldn't start", systemImage: "exclamationmark.triangle.fill").font(.headline)
            Text(message).font(.callout).foregroundStyle(.secondary)
            Button("Quit") { NSApplication.shared.terminate(nil) }
        }
        .padding(16)
    }
}

// MARK: - Same design language as the phone app

enum MacFinish {
    /// Accent per Apple finish (slightly lifted so it reads on glass).
    static func accent(_ color: String?) -> Color? {
        switch color {
        case "space-black": return Color(red: 0.36, green: 0.36, blue: 0.40)
        case "space-gray": return Color(red: 0.48, green: 0.49, blue: 0.52)
        case "silver": return Color(red: 0.66, green: 0.67, blue: 0.70)
        case "midnight": return Color(red: 0.29, green: 0.36, blue: 0.52)
        case "starlight": return Color(red: 0.79, green: 0.73, blue: 0.60)
        case "sky-blue": return Color(red: 0.36, green: 0.58, blue: 0.77)
        case "gold": return Color(red: 0.79, green: 0.64, blue: 0.42)
        case "blue": return Color(red: 0.23, green: 0.44, blue: 0.88)
        case "green": return Color(red: 0.18, green: 0.62, blue: 0.43)
        case "pink": return Color(red: 0.85, green: 0.44, blue: 0.56)
        case "purple": return Color(red: 0.45, green: 0.32, blue: 0.78)
        case "yellow": return Color(red: 0.85, green: 0.64, blue: 0.0)
        case "orange": return Color(red: 0.88, green: 0.48, blue: 0.06)
        default: return nil
        }
    }

    static func title(_ color: String?) -> String {
        guard let c = color, c != "unknown" else { return "" }
        return c.split(separator: "-").map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined(separator: " ")
    }
}

/// Find My–style pin: the Mac's own picture in a round glass bubble with a small tail and dot.
private struct MacBubble: View {
    let picture: NSImage?
    var size: CGFloat = 112

    var body: some View {
        VStack(spacing: 0) {
            ZStack {
                Circle().fill(.ultraThinMaterial).overlay(Circle().strokeBorder(.white.opacity(0.14), lineWidth: 1)).frame(width: size, height: size)
                if let picture {
                    Image(nsImage: picture).resizable().scaledToFit().frame(width: size * 0.72, height: size * 0.72)
                } else {
                    Image(systemName: "laptopcomputer").font(.system(size: size * 0.38)).foregroundStyle(.secondary)
                }
            }
            Triangle().fill(.quaternary).frame(width: size * 0.20, height: size * 0.12).offset(y: -2)
            Circle().fill(.quaternary).frame(width: size * 0.07, height: size * 0.07).padding(.top, 2)
        }
        .accessibilityHidden(true)
    }
}

private struct Triangle: Shape {
    func path(in r: CGRect) -> Path {
        var p = Path()
        p.move(to: CGPoint(x: r.minX, y: r.minY)); p.addLine(to: CGPoint(x: r.maxX, y: r.minY))
        p.addLine(to: CGPoint(x: r.midX, y: r.maxY)); p.closeSubpath()
        return p
    }
}

/// Touch ID–style status ring (fingerprint inside a thin ring) with a plain-language state beneath it.
private struct StatusRing: View {
    let state: String
    let symbol: String
    let color: Color
    let busy: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(spacing: 10) {
            ZStack {
                Circle().fill(color.opacity(0.16)).frame(width: 96, height: 96)
                Circle().fill(color.opacity(0.85)).frame(width: 72, height: 72)
                Circle().strokeBorder(.white.opacity(0.55), lineWidth: 1.5).frame(width: 58, height: 58)
                Image(systemName: symbol).font(.system(size: 28, weight: .regular)).foregroundStyle(.white)
                    .motionSafe(reduceMotion) { $0.symbolEffect(.pulse, options: .repeating, isActive: busy) }
            }
            Text(state).font(.title3.weight(.semibold))
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Status: \(state)")
    }
}

/// Round device badge (60 pt) – the caption lives in a separate grid row so everything lines up exactly.
private struct DeviceCircle<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        ZStack {
            Circle().fill(.ultraThinMaterial)
            Circle().strokeBorder(.white.opacity(0.14), lineWidth: 1)
            content
        }
        .frame(width: 60, height: 60)
    }
}

private struct DeviceCaption: View {
    let title: String
    let subtitle: String?
    var body: some View {
        VStack(spacing: 2) {
            Text(title).font(.footnote.weight(.semibold)).lineLimit(1)
            if let subtitle { Text(subtitle).font(.caption2).foregroundStyle(.secondary).lineLimit(1) }
        }
        .frame(width: 104)
    }
}

/// Plain, modern edge-to-edge phone: a dark glass slab with a hairline edge and a punch-hole camera.
private struct PhoneGlyph: View {
    var body: some View {
        ZStack(alignment: .top) {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(LinearGradient(colors: [Color(white: 0.20), Color(white: 0.08)], startPoint: .top, endPoint: .bottom))
            RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(.white.opacity(0.32), lineWidth: 1)
            Circle().fill(.black).overlay(Circle().strokeBorder(.white.opacity(0.25), lineWidth: 0.5))
                .frame(width: 3.6, height: 3.6).padding(.top, 4)
        }
        .frame(width: 26, height: 50)
        .accessibilityHidden(true)
    }
}

private struct HLine: Shape {
    func path(in r: CGRect) -> Path { var p = Path(); p.move(to: CGPoint(x: r.minX, y: r.midY)); p.addLine(to: CGPoint(x: r.maxX, y: r.midY)); return p }
}

/// The link between the two devices: dashed when idle, solid when a phone is connected, with a lock badge in the middle.
private struct SecureLink: View {
    let paired: Bool
    let connected: Bool
    let accent: Color
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        ZStack {
            HLine().stroke(connected ? accent : .secondary.opacity(0.5),
                           style: StrokeStyle(lineWidth: 2, lineCap: .round, dash: connected ? [] : [1, 6]))
                .frame(height: 2)
            Image(systemName: paired ? "lock.fill" : "link")
                .font(.system(size: 11, weight: .bold)).foregroundStyle(.white)
                .frame(width: 26, height: 26)
                .background(Circle().fill(connected ? Color.green : (paired ? accent.opacity(0.85) : Color.gray.opacity(0.55))))
                .motionSafe(reduceMotion) { $0.symbolEffect(.pulse, options: .repeating, isActive: connected) }
        }
        .frame(width: 78, height: 26)
        .accessibilityHidden(true)
    }
}

/// Model codes like "SM-N950F" are shown by their common names where known.
private func friendlyPhoneName(_ raw: String?) -> String {
    guard let raw, !raw.isEmpty else { return "Android phone" }
    let table: [(String, String)] = [("SM-N950", "Galaxy Note8"), ("SM-N960", "Galaxy Note9"), ("SM-G950", "Galaxy S8"),
        ("SM-G955", "Galaxy S8+"), ("SM-G960", "Galaxy S9"), ("SM-G965", "Galaxy S9+"), ("SM-G973", "Galaxy S10"),
        ("SM-G975", "Galaxy S10+"), ("SM-G991", "Galaxy S21"), ("SM-S901", "Galaxy S22"), ("SM-S911", "Galaxy S23")]
    return table.first { raw.hasPrefix($0.0) }?.1 ?? raw
}

// MARK: - Plain-language activity

private func friendlyReason(_ raw: String?) -> String? {
    guard var r = raw else { return nil }
    if r.hasPrefix("mac_action_failed:") { r = String(r.dropFirst("mac_action_failed:".count)) }
    switch r {
    case "mac_already_unlocked": return "Mac was already unlocked"
    case "accessibility_missing": return "Accessibility not allowed"
    case "password_not_set": return "no password saved"
    case "touch_id_required": return "Touch ID not confirmed"
    case "secure_input_active": return "a secure field was active"
    case "rssi_too_low", "rssi_required": return "phone was too far away"
    case "device_revoked", "unpaired_device": return "phone isn't paired"
    case "auth_locked": return "too many wrong tries"
    case "rate_limited": return "too many requests"
    case "signature_invalid", "key_integrity_failed": return "fingerprint check failed"
    case "challenge_expired", "nonce_invalid_or_used": return "request expired"
    default: return nil
    }
}

private struct FriendlyEvent {
    var text: String
    let symbol: String
    let color: Color

    init(_ ev: SecurityAuditEvent) {
        self.init(ev.event)
        if ev.event == .unlockDenied, let why = friendlyReason(ev.reason) { text += " — \(why)" }
    }

    init(_ type: AuditEventType) {
        switch type {
        case .pairStart: (text, symbol, color) = ("Pairing started", "plus.circle.fill", .secondary)
        case .pairSuccess: (text, symbol, color) = ("Phone paired", "checkmark.circle.fill", .green)
        case .pairDenied: (text, symbol, color) = ("Pairing refused", "xmark.circle.fill", .red)
        case .pairLocked: (text, symbol, color) = ("Pairing paused after wrong codes", "exclamationmark.lock.fill", .orange)
        case .pairExpired: (text, symbol, color) = ("Pairing code expired", "clock.fill", .secondary)
        case .challengeIssued: (text, symbol, color) = ("Phone asked to unlock", "iphone.radiowaves.left.and.right", .secondary)
        case .unlockAllowed: (text, symbol, color) = ("Unlocked with your phone", "lock.open.fill", .green)
        case .unlockDenied: (text, symbol, color) = ("Unlock refused", "xmark.circle.fill", .red)
        case .deviceRevoked: (text, symbol, color) = ("Phone removed", "minus.circle.fill", .orange)
        case .configChanged: (text, symbol, color) = ("Settings changed", "gearshape.fill", .secondary)
        }
    }
}

private func shortTime(_ iso: String) -> String {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let d = f.date(from: iso) ?? ISO8601DateFormatter().date(from: iso)
    return d?.formatted(date: .abbreviated, time: .shortened) ?? ""
}

private func openPrivacyPane(_ pane: String) {
    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?\(pane)") {
        NSWorkspace.shared.open(url)
    }
}

private func countdownText(_ s: Int) -> String {
    String(format: "%d:%02d", max(0, s) / 60, max(0, s) % 60)
}

// MARK: - Menu-bar popover (short, calm, always fits the screen)

private struct PopoverView: View {
    @ObservedObject var controller: AgentController
    var info: MacDisplayInfo?
    var picture: NSImage?
    var accent: Color?
    @AppStorage("onboardingDone") private var onboardingDone = false
    @State private var showPasswordSheet = false
    @State private var showEnableConfirm = false
    @State private var confirmUnpair = false

    private var needsPermissions: Bool {
        controller.bluetoothAuthState != .allowedAlways || !controller.accessibilityGranted
    }

    var body: some View {
        GlassGroup(spacing: 12) {
            VStack(spacing: 14) {
                connectionHero
                if !onboardingDone || needsPermissions { setupCard }
                phoneCard
                unlockCard
                footer
            }
        }
        .padding(20)
        .onAppear { controller.clearStatusBanner(); controller.refreshAll() }
        .sheet(isPresented: $showPasswordSheet) {
            PasswordSheet(controller: controller, isPresented: $showPasswordSheet) { _ = controller.setRealUnlock(true) }
        }
        .alert("Unlock this Mac with your phone?", isPresented: $showEnableConfirm) {
            Button("Turn On") { _ = controller.setRealUnlock(true) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("When your Mac is locked and your phone is close, your fingerprint on the phone will type your password for you. You can turn this off at any time.")
        }
    }

    private var connectionHero: some View {
        let ring = accent ?? Color.accentColor
        let phone = controller.pairedDevices.first
        let linked = controller.connectedCentralCount > 0
        return VStack(spacing: 10) {
            Grid(horizontalSpacing: 0, verticalSpacing: 8) {
                GridRow(alignment: .center) {
                    DeviceCircle {
                        if let picture { Image(nsImage: picture).resizable().scaledToFit().frame(width: 44, height: 44) }
                        else { Image(systemName: "laptopcomputer").font(.system(size: 24)).foregroundStyle(.secondary) }
                    }
                    SecureLink(paired: phone != nil, connected: linked, accent: ring)
                    DeviceCircle { PhoneGlyph() }
                }
                GridRow(alignment: .top) {
                    DeviceCaption(title: info?.name ?? "This Mac", subtitle: [MacFinish.title(info?.color)].filter { !$0.isEmpty }.first)
                    Color.clear.frame(width: 78, height: 1)
                    DeviceCaption(title: phone == nil ? "No phone" : friendlyPhoneName(phone?.deviceName), subtitle: phone == nil ? "Not paired" : "Paired")
                }
            }
            Text(statusText).font(.headline)
                .foregroundStyle(needsPermissions ? Color.orange : Color.primary)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(info?.name ?? "This Mac") and \(phone == nil ? "no phone" : friendlyPhoneName(phone?.deviceName)): \(statusText)")
    }

    // Header

    private var header: some View {
        HStack(spacing: 12) {
            Image(systemName: "touchid")
                .font(.system(size: 30)).foregroundStyle(.tint).symbolRenderingMode(.hierarchical)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("Fingo").font(.headline)
                HStack(spacing: 6) {
                    Circle().fill(statusColor).frame(width: 8, height: 8).accessibilityHidden(true)
                    Text(statusText).font(.subheadline).foregroundStyle(.secondary)
                }
            }
            Spacer()
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Fingo, \(statusText)")
    }

    private var statusText: String {
        if needsPermissions { return "Setup needed" }
        if controller.connectedCentralCount > 0 { return "Phone connected" }
        return controller.isAdvertising ? "Ready" : controller.bluetoothStateText
    }

    private var statusColor: Color {
        if needsPermissions { return .orange }
        return controller.isAdvertising ? .green : .secondary
    }

    // Setup

    private var setupCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                Text(needsPermissions ? "Allow access to continue" : "Finish setup").font(.headline)
                if !onboardingDone {
                    Button("Open setup guide") { SetupWindow.show() }.primaryAction().frame(maxWidth: .infinity)
                }
                if controller.bluetoothAuthState != .allowedAlways {
                    Button("Allow Bluetooth…") { openPrivacyPane("Privacy_Bluetooth") }.secondaryAction()
                }
                if !controller.accessibilityGranted {
                    Button("Allow Accessibility…") {
                        controller.requestAccessibilityPrompt()
                        openPrivacyPane("Privacy_Accessibility")
                    }
                    .secondaryAction()
                }
            }
        }
    }

    // Phone: one place to pair and unpair, no dialogs
    private var phoneCard: some View {
        Card {
            VStack(spacing: 12) {
                if controller.isPairingActive, let code = controller.pairingCode {
                    pairingCodeView(code)
                } else if let until = controller.pairingLockedUntil, until > Date() {
                    Label("Too many wrong codes. Try again at \(until.formatted(date: .omitted, time: .shortened)).",
                          systemImage: "exclamationmark.lock.fill").font(.callout).foregroundStyle(.red)
                } else if let dev = controller.pairedDevices.first {
                    HStack(spacing: 8) {
                        Button {
                            controller.startPairing(ttlSeconds: ProtocolConstants.defaultPairingTTLSeconds)
                        } label: { Label("Pair another", systemImage: "plus").frame(maxWidth: .infinity) }
                            .secondaryAction().controlSize(.large)
                        Button(role: confirmUnpair ? .destructive : nil) {
                            if confirmUnpair {
                                confirmUnpair = false
                                controller.revokeDevice(dev.deviceId)
                            } else {
                                confirmUnpair = true
                                Task { try? await Task.sleep(nanoseconds: 4_000_000_000); confirmUnpair = false }
                            }
                        } label: {
                            Label(confirmUnpair ? "Tap again to unpair" : "Unpair", systemImage: confirmUnpair ? "exclamationmark.triangle.fill" : "minus.circle")
                                .frame(maxWidth: .infinity)
                        }
                        .secondaryAction().controlSize(.large).tint(confirmUnpair ? .red : nil)
                    }
                    if let last = dev.lastUsedAt {
                        Text("Last used \(last.formatted(date: .abbreviated, time: .shortened))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                } else {
                    Button {
                        controller.startPairing(ttlSeconds: ProtocolConstants.defaultPairingTTLSeconds)
                    } label: { Label("Pair a phone", systemImage: "plus").frame(maxWidth: .infinity) }
                        .primaryAction().controlSize(.large)
                }
            }
        }
    }

    private func pairingCodeView(_ code: String) -> some View {
        VStack(spacing: 8) {
            Text("Type this code on your phone").font(.subheadline).foregroundStyle(.secondary)
            Text(code)
                .font(.system(size: 36, weight: .semibold).monospacedDigit())
                .contentTransition(.numericText()).tracking(5).textSelection(.enabled)
                .spokenCode(code)
            Text("Expires in \(countdownText(controller.pairingRemainingSeconds))")
                .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
            Button("Cancel") { controller.stopPairing() }.buttonStyle(.link)
        }
        .frame(maxWidth: .infinity)
    }

    // Unlock

    private var unlockCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 6) {
                Toggle(isOn: Binding(
                    get: { !controller.dryRun },
                    set: { on in
                        if on { controller.passwordConfigured ? (showEnableConfirm = true) : (showPasswordSheet = true) }
                        else { _ = controller.setRealUnlock(false) }
                    }
                )) {
                    Text("Unlock with my phone").font(.body)
                }
                .toggleStyle(.switch)
                if let banner = controller.statusBanner {
                    Label(banner, systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    // Last activity (one line; full list lives in Settings)

    @ViewBuilder private var lastActivity: some View {
        if let ev = controller.auditEvents.last {
            let f = FriendlyEvent(ev)
            HStack(spacing: 8) {
                Image(systemName: f.symbol).foregroundStyle(f.color).accessibilityHidden(true)
                Text(f.text).font(.subheadline)
                Spacer(minLength: 4)
                Text(shortTime(ev.timestamp)).font(.footnote).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 4)
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Last activity: \(f.text), \(shortTime(ev.timestamp))")
        }
    }

    private var footer: some View {
        HStack {
            Button("Settings…") { SettingsWindow.show() }.buttonStyle(.link)
            Spacer()
            Button("Quit") {
                controller.stopBLE()
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.link).foregroundStyle(.secondary)
        }
        .font(.subheadline)
    }
}

// MARK: - Settings window (all options, one place, native grouped form)

@MainActor
enum SettingsWindow {
    private static var window: NSWindow?

    static func show() {
        if window == nil {
            let host = NSHostingController(rootView: SettingsRoot(holder: ControllerHolder.shared))
            let w = NSWindow(contentViewController: host)
            w.title = "Fingo Settings"
            w.styleMask = [.titled, .closable, .fullSizeContentView]
            w.titlebarAppearsTransparent = true
            w.isReleasedWhenClosed = false
            w.isOpaque = false
            w.backgroundColor = .clear
            w.appearance = NSAppearance(named: .darkAqua)
            w.setContentSize(NSSize(width: 520, height: 680))
            w.center()
            window = w
        }
        StatusController.shared?.close()
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }
}

private struct SettingsRoot: View {
    @ObservedObject var holder: ControllerHolder
    var body: some View {
        Group {
            if let c = holder.controller { SettingsView(controller: c, info: holder.macInfo, picture: holder.macPicture) } else { StartupErrorView(message: holder.startupError ?? "Unknown error") }
        }
        .frame(width: 520, height: 680)
        .background { DarkGlass(tint: holder.accent) }
        .tint(holder.accent)
    }
}

private struct SettingsView: View {
    @ObservedObject var controller: AgentController
    var info: MacDisplayInfo?
    var picture: NSImage?
    @State private var launchAtLogin = (SMAppService.mainApp.status == .enabled)
    @State private var showPasswordSheet = false
    @State private var showEnableConfirm = false
    @State private var confirmUnpair = false
    @State private var confirmForgetPassword = false

    private func nearestPreset(_ v: Int) -> Int { [-60, -70, -80].min { abs($0 - v) < abs($1 - v) } ?? -70 }
    private var proximity: Binding<Int> {
        Binding(
            get: { controller.requireRSSI ? nearestPreset(controller.rssiThreshold) : 0 },
            set: { v in
                if v == 0 { controller.requireRSSI = false } else { controller.requireRSSI = true; controller.rssiThreshold = v }
            })
    }

    var body: some View {
        Form {
            Section {
                HStack(spacing: 16) {
                    MacBubble(picture: picture, size: 72)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(info?.name ?? "This Mac").font(.title3.weight(.semibold))
                        let sub = [MacFinish.title(info?.color), info?.chip?.replacingOccurrences(of: "Apple ", with: "")]
                            .compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
                        if !sub.isEmpty { Text(sub).foregroundStyle(.secondary) }
                    }
                    Spacer()
                }
                .listRowBackground(Color.clear)
            }

            Section("Phone") {
                if let dev = controller.pairedDevices.first {
                    LabeledContent {
                        Button(confirmUnpair ? "Tap again to unpair" : "Unpair", role: confirmUnpair ? .destructive : nil) {
                            if confirmUnpair {
                                confirmUnpair = false
                                controller.revokeDevice(dev.deviceId)
                            } else {
                                confirmUnpair = true
                                Task { try? await Task.sleep(nanoseconds: 4_000_000_000); confirmUnpair = false }
                            }
                        }
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(friendlyPhoneName(dev.deviceName))
                            Text(dev.attested ? "Hardware-protected key" : "Software key").font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                } else {
                    Text("No phone paired").foregroundStyle(.secondary)
                }
                if controller.isPairingActive, let code = controller.pairingCode {
                    LabeledContent("Pairing code") {
                        Text(code).font(.title3.monospacedDigit().weight(.semibold)).textSelection(.enabled).spokenCode(code)
                    }
                    LabeledContent("Expires in") { Text(countdownText(controller.pairingRemainingSeconds)).monospacedDigit().foregroundStyle(.secondary) }
                    Button("Cancel pairing") { controller.stopPairing() }
                } else {
                    Button(controller.pairedDevices.isEmpty ? "Pair a phone" : "Pair another phone") {
                        controller.startPairing(ttlSeconds: ProtocolConstants.defaultPairingTTLSeconds)
                    }
                }
            }

            Section {
                Toggle("Unlock with my phone", isOn: Binding(
                    get: { !controller.dryRun },
                    set: { on in
                        if on { controller.passwordConfigured ? (showEnableConfirm = true) : (showPasswordSheet = true) }
                        else { _ = controller.setRealUnlock(false) }
                    }))
                Picker("Works when my phone is", selection: proximity) {
                    Text("Right next to the Mac").tag(-60)
                    Text("Nearby").tag(-70)
                    Text("Anywhere in the room").tag(-80)
                    Text("Any distance").tag(0)
                }
                Toggle("Ask for Touch ID on this Mac first", isOn: Binding(
                    get: { controller.touchIDGateEnabled }, set: { _ = controller.setTouchIDGateEnabled($0) }))
                LabeledContent("Mac password") {
                    HStack(spacing: 8) {
                        Text(controller.passwordConfigured ? "Saved" : "Not set").foregroundStyle(.secondary)
                        Button(controller.passwordConfigured ? "Change…" : "Add…") { showPasswordSheet = true }
                        if controller.passwordConfigured { Button("Forget…", role: .destructive) { confirmForgetPassword = true } }
                    }
                }
                if let banner = controller.statusBanner {
                    Label(banner, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                }
            } header: {
                Text("Unlock")
            } footer: {
                Text("Your password stays in this Mac's Keychain and is typed only while the screen is locked and your fingerprint is confirmed on your phone.")
                    .font(.footnote).foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading).frame(maxWidth: .infinity, alignment: .leading)
            }

            Section("General") {
                Toggle("Start Fingo when I log in", isOn: $launchAtLogin)
                    .onChange(of: launchAtLogin) { _, on in
                        do { on ? try SMAppService.mainApp.register() : try SMAppService.mainApp.unregister() }
                        catch { launchAtLogin = (SMAppService.mainApp.status == .enabled) }
                    }
            }

            Section("Recent activity") {
                let events = Array(controller.auditEvents.suffix(6).reversed())
                if events.isEmpty { Text("Nothing yet").foregroundStyle(.secondary) }
                ForEach(events, id: \.sequence) { ev in
                    let f = FriendlyEvent(ev)
                    LabeledContent {
                        Text(shortTime(ev.timestamp)).foregroundStyle(.secondary)
                    } label: {
                        Label { Text(f.text) } icon: { Image(systemName: f.symbol).foregroundStyle(f.color) }
                    }
                }
            }

            Section {
                DisclosureGroup("Advanced") {
                    LabeledContent("Mac ID") { Text(controller.macId).font(.footnote.monospaced()).textSelection(.enabled) }
                    Label(controller.auditChainValid ? "Activity log verified" : "Activity log was modified",
                          systemImage: controller.auditChainValid ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                        .foregroundStyle(controller.auditChainValid ? Color.secondary : Color.red).font(.footnote)
                    Button("Open setup guide") { SetupWindow.show() }
                }
            } footer: {
                Text("Everything stays on this Mac and your phone. No accounts, no cloud, no analytics.")
                    .font(.footnote).foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
        .onAppear { controller.clearStatusBanner(); controller.refreshAll() }
        .sheet(isPresented: $showPasswordSheet) {
            PasswordSheet(controller: controller, isPresented: $showPasswordSheet) { _ = controller.setRealUnlock(true) }
        }
        .alert("Unlock this Mac with your phone?", isPresented: $showEnableConfirm) {
            Button("Turn On") { _ = controller.setRealUnlock(true) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("When your Mac is locked and your phone is close, your fingerprint on the phone will type your password for you.")
        }
        .confirmationDialog("Forget your Mac password?", isPresented: $confirmForgetPassword) {
            Button("Forget password", role: .destructive) { _ = controller.clearLoginPassword() }
            Button("Cancel", role: .cancel) {}
        } message: { Text("Phone unlock will turn off until you add it again.") }
    }
}

/// Adds or changes the password (verified against the real login first).
private struct PasswordSheet: View {
    @ObservedObject var controller: AgentController
    @Binding var isPresented: Bool
    var onSaved: () -> Void
    @State private var password = ""
    @State private var requireTouchID = false
    @State private var error: String?
    @State private var busy = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Image(systemName: "key.fill").font(.title).foregroundStyle(.tint).accessibilityHidden(true)
            Text("Your Mac password").font(.title3.weight(.semibold))
            Text("It's checked, then stored only in this Mac's Keychain. It's typed only while the screen is locked and your fingerprint is confirmed on your phone.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SecureField("Password", text: $password)
                .textFieldStyle(.roundedBorder).focused($focused)
                .accessibilityLabel("Mac login password")
                .onSubmit(save)
            Toggle("Ask for Touch ID on this Mac first", isOn: $requireTouchID)
            if let error { Label(error, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { password = ""; isPresented = false }.keyboardShortcut(.cancelAction)
                Button(busy ? "Checking…" : "Save and turn on", action: save)
                    .keyboardShortcut(.defaultAction).disabled(password.isEmpty || busy)
            }
        }
        .padding(24)
        .frame(width: 380)
        .onAppear { focused = true }
    }

    private func save() {
        guard !password.isEmpty, !busy else { return }
        busy = true; error = nil
        let candidate = password
        DispatchQueue.global(qos: .userInitiated).async {
            let ok = LoginPasswordCheck.verify(candidate)
            DispatchQueue.main.async {
                busy = false
                guard ok else { error = "That isn't your Mac login password."; return }
                let saved = controller.saveLoginPassword(candidate, requireTouchID: requireTouchID)
                password = ""
                if saved { isPresented = false; onSaved() } else { error = "Couldn't save to the Keychain." }
            }
        }
    }
}

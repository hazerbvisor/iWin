import Foundation
import SwiftUI
import UniformTypeIdentifiers
import UIKit

@MainActor
private final class DebugSession: ObservableObject {
    static let shared = DebugSession()
    @Published var waiting = false
    @Published var ready = false
    @Published var message = "Not connected. Hybrid can still use AOT and interpretation."
    @Published var probing = false
    @Published var probe = ""

    private func preflight() -> Int32? {
        #if arch(arm64) && !targetEnvironment(simulator)
        let initial = iwin_debug_state()
        guard initial >= 0 else {
            message = initial == -2 ? "Re-sign with get-task-allow enabled." : "Cannot check debugger status."
            return nil
        }
        let txm = iwin_txm()
        guard txm >= 0 else { message = "Cannot determine TXM support. JIT stays off."; return nil }
        guard initial & 2 == 0 else { message = "Disconnect the existing debugger and retry."; return nil }
        return txm
        #else
        message = "StikDebug requires a physical iPad."
        return nil
        #endif
    }

    private func attach(txm: Int32) async -> Bool {
        #if arch(arm64) && !targetEnvironment(simulator)
        guard let id = Bundle.main.bundleIdentifier else { message = "Missing bundle ID."; return false }
        var request = URLComponents()
        request.scheme = "stikdebug"
        request.host = "enable-jit"
        request.queryItems = [URLQueryItem(name: "bundle-id", value: id),
                              URLQueryItem(name: "pid", value: String(getpid()))]
        if txm == 1 { request.queryItems?.append(URLQueryItem(name: "script-name", value: "universal.js")) }
        guard let url = request.url else { message = "Invalid StikDebug URL."; return false }
        waiting = true
        defer { waiting = false }
        message = "Waiting for StikDebug…"
        let app = UIApplication.shared
        let background = app.beginBackgroundTask(withName: "StikDebug attachment", expirationHandler: nil)
        defer { if background != .invalid { app.endBackgroundTask(background) } }
        guard await app.open(url, options: [:]) else {
            message = "Could not open StikDebug. Check that it’s installed."
            return false
        }
        let deadline = Date().addingTimeInterval(25)
        repeat {
            if iwin_debug_state() == (txm == 1 ? 3 : 1) { return true }
            try? await Task.sleep(for: .milliseconds(100))
        } while Date() < deadline
        message = "Attachment timed out. Check StikDebug and retry."
        return false
        #else
        return false
        #endif
    }

    func connect() async {
        #if arch(arm64) && !targetEnvironment(simulator)
        guard !waiting, !ready, let txm = preflight() else { return }
        guard await attach(txm: txm) else { return }
        ready = txm == 1 ? iwin_prepare_pool() == 1 : winpad_direct_session() == 1
        message = ready ? "JIT ready for this session" : "Executable memory unavailable. Using AOT and interpretation."
        #endif
    }

    /// One-shot measurement of the executable-memory budget. On TXM the probe
    /// prepares its regions and detaches the debugger itself, so it has to run
    /// before the pool is installed; relaunch the app to measure again.
    func runProbe() async {
        #if arch(arm64) && !targetEnvironment(simulator)
        guard !waiting, !probing, !ready, let txm = preflight() else { return }
        guard await attach(txm: txm) else { return }
        probing = true
        let state = iwin_debug_state()
        let before = iwin_phys_footprint()
        Task.detached(priority: .userInitiated) { [session = self] in
            var buffer = [CChar](repeating: 0, count: 8192)
            let full = winpad_jit_probe(txm, state, &buffer, buffer.count)
            let body = String(cString: buffer)
            let after = iwin_phys_footprint()
            let text = "txm \(txm) state \(state) full \(full)\n\(body)footprint \(before >> 10) → \(after >> 10) KiB"
            await MainActor.run {
                session.probe = text
                session.probing = false
                session.message = "Probe finished. Restart the app before enabling JIT again."
            }
        }
        #endif
    }
}

@main
struct WinPadApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                NavigationStack { RuntimeView() }
                    .tabItem { Label("Runtime", systemImage: "terminal") }
                NavigationStack { MediaSetup() }
                    .tabItem { Label("Windows media", systemImage: "opticaldisc") }
            }
        }
    }
}

@MainActor
private struct RuntimeView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @ScaledMetric(relativeTo: .body) private var actionWidth: CGFloat = 205
    @ObservedObject private var session = DebugSession.shared
    @State private var sampleMode: Interpreter.Mode = .interpreter
    @State private var lastMode = Interpreter.Mode.interpreter
    @State private var pickingFile = false
    @State private var running = false
    @State private var name = ""
    @State private var result: RunResult?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                Text("Run a small Windows ARM64 executable. Each run starts a fresh session. The Windows desktop is unavailable.")
                    .foregroundStyle(.secondary)

                RuntimeStatusCard(selection: $sampleMode,
                                  actualMode: (running || (result?.status ?? -1) >= 0) ? lastMode : nil,
                                  running: running, report: result?.report)

                if #available(iOS 26, *), sampleMode == .hybrid {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(session.message).accessibilityIdentifier("runtime.jit.session")
                        if !session.ready {
                            Button("Enable JIT with StikDebug") { Task { await session.connect() } }
                                .buttonStyle(.bordered).disabled(running || session.waiting || session.probing)
                            Button("Measure JIT memory") { Task { await session.runProbe() } }
                                .buttonStyle(.bordered).disabled(running || session.waiting || session.probing)
                            if session.probing { ProgressView("Probing executable memory…") }
                            Text("Use a development signature and enable Developer Mode. In LiveContainer, enable Use LiveContainer’s Bundle ID.").font(.caption)
                        }
                        if !session.probe.isEmpty {
                            Text(session.probe).font(.system(.caption2, design: .monospaced))
                                .textSelection(.enabled)
                                .accessibilityIdentifier("runtime.jit.probe")
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }

                GroupBox {
                    LazyVGrid(columns: actionColumns, alignment: .leading, spacing: 10) {
                        controls
                    }
                    .padding(.vertical, 6)
                } label: {
                    Label("Run an executable", systemImage: "play.circle")
                        .font(.headline)
                }
                .controlSize(.regular)
                .disabled(running)

                InputDemoControls(onRun: startInputSample)
                    .disabled(running)

                if running {
                    ProgressView("Running \(name)…")
                        .accessibilityIdentifier("run.progress")
                } else if let result {
                    ResultView(name: name, mode: lastMode, result: result)
                } else {
                    ContentUnavailableView("Ready to run", systemImage: "terminal",
                        description: Text("Try a bundled sample or choose an ARM64 .exe file up to 32 MiB. The samples work without Windows media."))
                }
            }
            .frame(maxWidth: 840, alignment: .leading)
            .padding()
            .frame(maxWidth: .infinity)
        }
        .disabled(session.waiting)
        .accessibilityIdentifier("runtime.scroll")
        .navigationTitle("iWin")
        .fileImporter(isPresented: $pickingFile, allowedContentTypes: [.data]) { selection in
            switch selection {
            case .success(let url): start(url, mode: sampleMode == .hybrid ? .hybrid : .interpreter)
            case .failure(let error):
                let failure = error as NSError
                if failure.domain != NSCocoaErrorDomain || failure.code != CocoaError.Code.userCancelled.rawValue {
                    fail("Import", error.localizedDescription)
                }
            }
        }
    }

    private var actionColumns: [GridItem] {
        if dynamicTypeSize.isAccessibilitySize || horizontalSizeClass == .compact {
            return [GridItem(.flexible(), spacing: 10, alignment: .leading)]
        }
        return [GridItem(.adaptive(minimum: actionWidth), spacing: 10, alignment: .leading)]
    }

    @ViewBuilder private var controls: some View {
        Button {
            sample("hello")
        } label: {
            actionLabel("Run hello", icon: "play.fill")
        }
        .buttonStyle(.borderedProminent)
        .accessibilityIdentifier("run.hello")

        runAction("Run drawing", icon: "paintbrush", id: "run.draw") { sample("draw") }
        runAction("Open EXE", icon: "folder", id: "run.open") { pickingFile = true }
            .keyboardShortcut("o")
            .accessibilityHint("Select a Windows ARM64 executable in Files")
        runAction("Run services", icon: "gearshape.2", id: "run.services") { sample("services") }
        runAction("Run linked DLLs", icon: "link", id: "run.linked") { startLinkedSample() }
        runAction("Run DLL startup", icon: "arrow.triangle.branch", id: "run.attach") { startAttachSample() }
        runAction("Run TLS startup", icon: "memorychip", id: "run.tls") { startTLSSample() }
        runAction("Run delay import (Interpreter)", icon: "link.badge.plus", id: "run.delay") { startDelaySample() }
        runAction("Run bound reservation (Interpreter)", icon: "checkmark.shield", id: "run.bound") { startBoundSample() }
    }

    private func actionLabel(_ title: LocalizedStringKey, icon: String) -> some View {
        Label(title, systemImage: icon)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
    }

    private func runAction(_ title: LocalizedStringKey, icon: String, id: String,
                           action: @escaping () -> Void) -> some View {
        Button(action: action) { actionLabel(title, icon: icon) }
            .buttonStyle(.bordered)
            .accessibilityIdentifier(id)
    }

    private func sample(_ resource: String) {
        guard let url = Bundle.main.url(forResource: resource, withExtension: "exe") else {
            fail(resource, "The sample is missing from this build.")
            return
        }
        start(url, mode: sampleMode)
    }

    private func startLinkedSample() {
        guard !running else { return }
        let mode = sampleMode
        lastMode = mode
        name = "client.exe"
        running = true
        result = nil
        Task { @MainActor in
            defer { running = false }
            result = await Task.detached(priority: .userInitiated) {
                Interpreter.runLinkedSample(mode: mode)
            }.value
        }
    }

    private func startAttachSample() {
        guard !running else { return }
        let mode = sampleMode
        lastMode = mode
        name = "attach-root.exe"
        running = true
        result = nil
        Task { @MainActor in
            defer { running = false }
            result = await Task.detached(priority: .userInitiated) {
                Interpreter.runAttachSample(mode: mode)
            }.value
        }
    }

    private func startTLSSample() {
        guard !running else { return }
        let mode = sampleMode
        lastMode = mode
        name = "tls-linked.exe"
        running = true
        result = nil
        Task { @MainActor in
            defer { running = false }
            result = await Task.detached(priority: .userInitiated) {
                Interpreter.runTLSSample(mode: mode)
            }.value
        }
    }

    private func startDelaySample() {
        guard !running else { return }
        lastMode = .interpreter
        name = "delay-client.exe"
        running = true
        result = nil
        Task { @MainActor in
            defer { running = false }
            result = await Task.detached(priority: .userInitiated) {
                Interpreter.runDelaySample()
            }.value
        }
    }

    private func startBoundSample() {
        guard !running else { return }
        lastMode = .interpreter
        name = "bound-client.exe"
        running = true
        result = nil
        Task { @MainActor in
            defer { running = false }
            result = await Task.detached(priority: .userInitiated) {
                Interpreter.runBoundSample()
            }.value
        }
    }

    private func startInputSample(key: UInt8, x: UInt16, y: UInt16) {
        guard !running else { return }
        let mode = sampleMode
        lastMode = mode
        let keyLabel = key == 0x41 ? "A" : "B"
        name = "input-root.exe · \(keyLabel), x: \(x), y: \(y)"
        running = true
        result = nil
        Task { @MainActor in
            defer { running = false }
            result = await Task.detached(priority: .userInitiated) {
                Interpreter.runInputSample(key: key, x: x, y: y, mode: mode)
            }.value
        }
    }

    private func fail(_ title: String, _ message: String) {
        name = title
        result = RunResult(status: -1, report: message, frame: nil)
    }

    private func start(_ url: URL, mode: Interpreter.Mode = .interpreter) {
        guard !running else { return }
        lastMode = mode
        name = url.lastPathComponent
        running = true
        result = nil
        Task { @MainActor in
            defer { running = false }
            do {
                result = try await Task.detached(priority: .userInitiated) {
                    try Interpreter.run(url: url, mode: mode)
                }.value
            } catch {
                fail(url.lastPathComponent, error.localizedDescription)
            }
        }
    }
}

private extension Interpreter.Mode {
    var displayName: String {
        switch self {
        case .interpreter: "Interpreter"
        case .compiledSample: "Precompiled samples (AOT)"
        case .hybrid: "Hybrid"
        case .blockSample: "Block interpreter"
        }
    }

    var resultName: String {
        self == .compiledSample ? "Precompiled sample" : displayName
    }

    var resultIdentifier: String {
        switch self {
        case .interpreter: "run.interpreted"
        case .compiledSample: "run.compiled"
        case .hybrid: "run.hybrid"
        case .blockSample: "run.block"
        }
    }
}

private struct RuntimeStatusCard: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Binding var selection: Interpreter.Mode
    let actualMode: Interpreter.Mode?
    let running: Bool
    let report: String?

    private var jitStatus: String {
        guard actualMode == .hybrid else { return "No native JIT run yet" }
        if running { return "Running Hybrid…" }
        let summary = report?.split(separator: "\n").dropFirst().first ?? ""
        return summary.contains(", JIT 0 calls") ? "Not used on last run" : "Used on last run"
    }

    private var compact: Bool { horizontalSizeClass == .compact || dynamicTypeSize.isAccessibilitySize }

    private var statusLayout: AnyLayout {
        compact
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 10))
            : AnyLayout(HStackLayout(alignment: .top, spacing: 24))
    }

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                statusLayout {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("Native JIT", systemImage: "bolt")
                            .font(.headline)
                        Text(jitStatus)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .accessibilityIdentifier("runtime.jit.status")
                        Text("Hybrid prefers AOT for bundled samples. A ready JIT session may still show zero calls.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    VStack(alignment: .leading, spacing: 4) {
                        Label("Selected mode", systemImage: "cpu")
                            .font(.headline)
                        Text(selection.displayName)
                            .font(.subheadline)
                            .foregroundStyle(.primary)
                            .accessibilityIdentifier("runtime.mode.selected")
                        if let actualMode {
                            Text(running ? "Running: \(actualMode.displayName)" : "Last run: \(actualMode.displayName)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .accessibilityIdentifier("runtime.mode.actual")
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                Divider()
                if compact {
                    samplePicker.pickerStyle(.menu)
                } else {
                    samplePicker.pickerStyle(.segmented)
                }
                Text("Open EXE uses Hybrid when selected, otherwise Interpreter. Only open trusted ARM64 programs. Delay import and bound reservation always use Interpreter.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 6)
        } label: {
            Label("Runtime status", systemImage: "gauge.with.dots.needle.50percent")
                .font(.headline)
        }
    }

    private var samplePicker: some View {
        Picker("Bundled sample mode", selection: $selection) {
            Text("Interpreter").tag(Interpreter.Mode.interpreter)
            Text("AOT").tag(Interpreter.Mode.compiledSample)
            Text("Block interpreter").tag(Interpreter.Mode.blockSample)
            Text("Hybrid").tag(Interpreter.Mode.hybrid)
        }
        .disabled(running)
        .accessibilityIdentifier("mode.selector")
    }
}

private struct InputDemoControls: View {
    let onRun: (UInt8, UInt16, UInt16) -> Void
    @State private var key: UInt8 = 0x41
    @State private var x = 160.0
    @State private var y = 100.0

    init(onRun: @escaping (UInt8, UInt16, UInt16) -> Void) {
        self.onRun = onRun
    }

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                Text("Choose a key and a pointer position on the 320 × 200 guest display. Each run starts the original guest again, sends a short input sequence, closes it, then shows its final frame. This is not a live desktop.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                Picker("Guest key", selection: $key) {
                    Text("A").tag(UInt8(0x41))
                    Text("B").tag(UInt8(0x42))
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("input.key")

                coordinateSlider("Pointer X", value: $x, upper: Double(Interpreter.width - 1), id: "input.x")
                coordinateSlider("Pointer Y", value: $y, upper: Double(Interpreter.height - 1), id: "input.y")

                Button("Run input demo", systemImage: "play.fill") {
                    onRun(key, UInt16(x), UInt16(y))
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .accessibilityIdentifier("run.input")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 6)
        } label: {
            Label("Input demo", systemImage: "cursorarrow.rays")
                .font(.headline)
        }
        .accessibilityElement(children: .contain)
    }

    private func coordinateSlider(_ title: String, value: Binding<Double>, upper: Double, id: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                Spacer()
                Text(Int(value.wrappedValue), format: .number)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            .accessibilityHidden(true)

            Slider(value: value, in: 0...upper, step: 1) {
                Text(title)
            }
            .accessibilityValue(Text(Int(value.wrappedValue), format: .number))
            .accessibilityIdentifier(id)
        }
    }
}

private struct ResultView: View {
    let name: String
    let mode: Interpreter.Mode
    let result: RunResult

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(name, systemImage: result.status < 0 ? "exclamationmark.triangle" : "doc")
                .font(.headline)
                .accessibilityIdentifier(result.status < 0 ? "run.error" : "run.finished")
                .accessibilityHint(result.status < 0 ? "The runtime report explains the error" : "The completed run is shown below")
            if result.status >= 0 {
                Text(mode.resultName)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier(mode.resultIdentifier)
            }
            if let pixels = result.frame {
                DisplaySurface(pixels: pixels)
                    .aspectRatio(CGFloat(Interpreter.width) / CGFloat(Interpreter.height), contentMode: .fit)
                    .frame(maxWidth: 640)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            GroupBox("Runtime report") {
                Text(verbatim: result.report)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.top, 6)
                    .accessibilityIdentifier("run.report")
            }
        }
    }
}

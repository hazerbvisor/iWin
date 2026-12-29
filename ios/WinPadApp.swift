

import Foundation
import SwiftUI
import UniformTypeIdentifiers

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

private struct RuntimeView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @ScaledMetric(relativeTo: .body) private var actionWidth: CGFloat = 205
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
                        Text("Hybrid tries native arithmetic on iPadOS 17.4–18.x with StikDebug. Other instructions use AOT or the interpreter.")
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

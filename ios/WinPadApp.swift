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
    @State private var compiledSamples = false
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

                Toggle(isOn: $compiledSamples) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Use precompiled samples (AOT)")
                            .font(.headline)
                        Text("Only eligible bundled samples are compiled at build time. Open EXE, delay import and bound reservation always use the interpreter.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                .disabled(running)
                .accessibilityIdentifier("mode.compiled")

                ViewThatFits(in: .horizontal) {
                    HStack { controls.fixedSize() }
                    VStack(alignment: .leading, spacing: 12) { controls }
                }
                .controlSize(.large)
                .disabled(running)

                InputDemoControls(onRun: startInputSample)
                    .disabled(running)

                if running {
                    ProgressView("Running \(name)…")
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
        .navigationTitle("WinPad")
        .fileImporter(isPresented: $pickingFile, allowedContentTypes: [.data]) { selection in
            switch selection {
            case .success(let url): start(url)
            case .failure(let error): fail("Import", error.localizedDescription)
            }
        }
    }

    @ViewBuilder private var controls: some View {
        Button("Run hello", systemImage: "play.fill") { sample("hello") }
            .buttonStyle(.borderedProminent)
            .accessibilityIdentifier("run.hello")
        Button("Run drawing", systemImage: "paintbrush") { sample("draw") }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("run.draw")
        Button("Run services", systemImage: "gearshape.2") { sample("services") }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("run.services")
        Button("Run linked DLLs", systemImage: "link") { startLinkedSample() }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("run.linked")
        Button("Run DLL startup", systemImage: "arrow.triangle.branch") { startAttachSample() }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("run.attach")
        Button("Run TLS startup", systemImage: "memorychip") { startTLSSample() }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("run.tls")
        Button("Run delay import (Interpreter)", systemImage: "link.badge.plus") { startDelaySample() }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("run.delay")
        Button("Run bound reservation (Interpreter)", systemImage: "checkmark.shield") { startBoundSample() }
            .buttonStyle(.bordered)
            .accessibilityIdentifier("run.bound")
        Button("Open EXE", systemImage: "folder") { pickingFile = true }
            .buttonStyle(.bordered)
            .keyboardShortcut("o")
    }

    private func sample(_ resource: String) {
        guard let url = Bundle.main.url(forResource: resource, withExtension: "exe") else {
            fail(resource, "The sample is missing from this build.")
            return
        }
        start(url, mode: compiledSamples ? .compiledSample : .interpreter)
    }

    private func startLinkedSample() {
        guard !running else { return }
        let mode: Interpreter.Mode = compiledSamples ? .compiledSample : .interpreter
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
        let mode: Interpreter.Mode = compiledSamples ? .compiledSample : .interpreter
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
        let mode: Interpreter.Mode = compiledSamples ? .compiledSample : .interpreter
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
        let mode: Interpreter.Mode = compiledSamples ? .compiledSample : .interpreter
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

private struct InputDemoControls: View {
    let onRun: (UInt8, UInt16, UInt16) -> Void
    @State private var key: UInt8 = 0x41
    @State private var x = 160.0
    @State private var y = 100.0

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
            if result.status >= 0 {
                Text(mode == .compiledSample ? "Precompiled sample" : "Interpreter")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier(mode == .compiledSample ? "run.compiled" : "run.interpreted")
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

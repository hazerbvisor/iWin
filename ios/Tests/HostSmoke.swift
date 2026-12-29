import Foundation

@main
enum HostSmoke {
    /// Compare only original bundled sample results. The extra block dispatch
    /// statistics describe interpreted guest work, never native JIT permission.
    private static func checkBlock(_ block: RunResult, against interpreter: RunResult,
                                   aot: RunResult) {
        precondition(block.status == interpreter.status && block.status == aot.status, block.report)
        precondition(block.frame == interpreter.frame && block.frame == aot.frame, "Block frame mismatch")

        let original = interpreter.report.components(separatedBy: "\n")
        let precompiled = aot.report.components(separatedBy: "\n")
        let portable = block.report.components(separatedBy: "\n")
        precondition(original.count >= 2 && precompiled.count >= 2 && portable.count >= 3, block.report)
        precondition(original[0] == portable[0] && precompiled[0] == portable[0], block.report)
        precondition(portable[1].contains("Portable blocks steps"), block.report)
        func totalSteps(_ line: String) -> Int? { line.split(separator: " ").first.flatMap { Int($0) } }
        guard let steps = totalSteps(portable[1]) else { fatalError("Missing Block instruction total") }
        precondition(totalSteps(original[1]) == steps && totalSteps(precompiled[1]) == steps, block.report)

        let stats = portable[2]
        precondition(stats.hasPrefix("Portable block dispatches ") && stats.hasSuffix("(no native JIT)"), block.report)
        let fields = stats.split(separator: " ")
        precondition(fields.count == 13, stats)
        guard let dispatches = Int(String(fields[3]).trimmingCharacters(in: CharacterSet(charactersIn: ","))),
              let guest = Int(String(fields[6]).trimmingCharacters(in: CharacterSet(charactersIn: ","))),
              let longest = Int(fields[9]) else { fatalError("Invalid Block dispatch counters: \(stats)") }
        precondition(dispatches > 0 && dispatches <= guest && guest <= steps, stats)
        precondition(longest > 0 && longest <= guest, stats)
        precondition(portable.dropFirst(3).elementsEqual(original.dropFirst(2)), block.report)
        precondition(portable.dropFirst(3).elementsEqual(precompiled.dropFirst(2)), block.report)
    }

    static func main() throws {
        for (sample, expected) in [
            ("hello", "Hello from Windows ARM64!"),
            ("services", "File, registry, thread and NT checks passed."),
            ("draw", "Exit code 0")
        ] {
            let url = URL(fileURLWithPath: "fixtures/\(sample).exe")
            let result = try Interpreter.run(url: url)
            precondition(result.report.contains(expected) && result.report.contains("Exit code 0"), result.report)
            let compiled = try Interpreter.run(url: url, mode: .compiledSample)
            let block = try Interpreter.run(url: url, mode: .blockSample)
            checkBlock(block, against: result, aot: compiled)
            precondition(compiled.status == result.status && compiled.report.contains("Exit code 0"), compiled.report)
            precondition(compiled.report.contains(expected), compiled.report)
            precondition(result.report.contains("Interpreter steps") && compiled.report.contains("AOT steps"))
            // Ignore execution mode and total step count. Compare API counts and stdout.
            precondition(compiled.report.components(separatedBy: "\n").dropFirst(2)
                .elementsEqual(result.report.components(separatedBy: "\n").dropFirst(2)))
            precondition(result.frame == compiled.frame, "Frame differs between execution modes")
            if sample == "draw" {
                precondition(result.status == 1, result.report)
                guard let frame = result.frame else { fatalError("No frame") }
                // Compare every pixel against the original guest program's intended image.
                for y in 0..<200 {
                    for x in 0..<320 {
                        let dx = x - 160, dy = y - 100
                        let distance = dx * dx + dy * dy
                        let bgra: [UInt8]
                        switch distance {
                        case ..<1600: bgra = [0x52, 0xba, 0xff, 0xff]
                        case ..<3600: bgra = [0x48, 0x20, 0x0b, 0xff]
                        case ..<4900: bgra = [0xff, 0xd0, 0x5a, 0xff]
                        default: bgra = [UInt8(0x38 + y), 0x20, 0x0b, 0xff]
                        }
                        let offset = (y * 320 + x) * 4
                        precondition(frame[offset..<(offset + 4)].elementsEqual(bgra), "Wrong BGRA at (\(x),\(y))")
                    }
                }
            } else {
                precondition(result.status == 0 && result.frame == nil, result.report)
            }
            print("\(sample).exe: \(result.report)")
            print("\(sample).exe compiled mode: \(compiled.report)")
            print("\(sample).exe Block mode: \(block.report)")
        }

        let linked = Interpreter.runLinkedSample()
        let compiledLinked = Interpreter.runLinkedSample(mode: .compiledSample)
        let blockLinked = Interpreter.runLinkedSample(mode: .blockSample)
        checkBlock(blockLinked, against: linked, aot: compiledLinked)
        for result in [linked, compiledLinked, blockLinked] {
            precondition(result.status == 0 && result.frame == nil, result.report)
            precondition(result.report.contains("Guest DLL returned 42.") && result.report.contains("Exit code 0"), result.report)
        }
        precondition(linked.report.contains("Interpreter steps") && compiledLinked.report.contains("AOT steps"))
        precondition(compiledLinked.report.components(separatedBy: "\n").dropFirst(2)
            .elementsEqual(linked.report.components(separatedBy: "\n").dropFirst(2)))
        var short = [CChar](repeating: 77, count: 32)
        let badMode = short.withUnsafeMutableBufferPointer {
            winpad_run_linked_sample(42, $0.baseAddress, 9)
        }
        precondition(badMode == -1 && short[8] == 0 && short.dropFirst(9).allSatisfy { $0 == 77 })
        precondition(winpad_run_linked_sample(0, nil, 0) == -1)
        print("linked sample: \(linked.report)")
        print("linked sample compiled mode: \(compiledLinked.report)")

        let attach = Interpreter.runAttachSample()
        let compiledAttach = Interpreter.runAttachSample(mode: .compiledSample)
        let blockAttach = Interpreter.runAttachSample(mode: .blockSample)
        checkBlock(blockAttach, against: attach, aot: compiledAttach)
        for result in [attach, compiledAttach, blockAttach] {
            precondition(result.status == 0 && result.frame == nil, result.report)
            precondition(result.report.contains("DLL process attach: 17 -> 42.") && result.report.contains("Exit code 0"), result.report)
            precondition(result.report.contains("81 "), result.report)
        }
        precondition(attach.report.contains("Interpreter steps") && compiledAttach.report.contains("AOT steps"))
        precondition(compiledAttach.report.components(separatedBy: "\n").dropFirst(2)
            .elementsEqual(attach.report.components(separatedBy: "\n").dropFirst(2)))
        var attachGuard = [CChar](repeating: 77, count: 32)
        let invalidAttach = attachGuard.withUnsafeMutableBufferPointer {
            winpad_run_attach_sample(-1, $0.baseAddress, 9)
        }
        precondition(invalidAttach == -1 && attachGuard[8] == 0 && attachGuard.dropFirst(9).allSatisfy { $0 == 77 })
        precondition(winpad_run_attach_sample(0, nil, 0) == -1)
        print("DLL startup sample: \(attach.report)")
        print("DLL startup sample compiled mode: \(compiledAttach.report)")

        let tls = Interpreter.runTLSSample()
        let compiledTLS = Interpreter.runTLSSample(mode: .compiledSample)
        let blockTLS = Interpreter.runTLSSample(mode: .blockSample)
        checkBlock(blockTLS, against: tls, aot: compiledTLS)
        for result in [tls, compiledTLS, blockTLS] {
            precondition(result.status == 0 && result.frame == nil, result.report)
            precondition(result.report.contains("Static TLS callbacks: 29 + 13 = 42.") && result.report.contains("Exit code 0"), result.report)
        }
        precondition(tls.report.contains("167 Interpreter steps") && compiledTLS.report.contains("167 AOT steps"))
        precondition(compiledTLS.report.components(separatedBy: "\n").dropFirst(2)
            .elementsEqual(tls.report.components(separatedBy: "\n").dropFirst(2)))
        var tlsGuard = [CChar](repeating: 77, count: 32)
        let invalidTLS = tlsGuard.withUnsafeMutableBufferPointer {
            winpad_run_tls_sample(-1, $0.baseAddress, 9)
        }
        precondition(invalidTLS == -1 && tlsGuard[8] == 0 && tlsGuard.dropFirst(9).allSatisfy { $0 == 77 })
        precondition(winpad_run_tls_sample(0, nil, 0) == -1)
        print("Static TLS startup sample: \(tls.report)")
        print("Static TLS startup sample compiled mode: \(compiledTLS.report)")

        let delay = Interpreter.runDelaySample()
        precondition(delay.status == 0 && delay.frame == nil, delay.report)
        let delayLines = delay.report.components(separatedBy: "\n")
        precondition(delayLines.contains("Exit code 0") && delayLines.contains("126 Interpreter steps, 1 thread(s)"), delay.report)
        precondition(delayLines.contains("LoadLibraryA × 1") && delayLines.contains("GetProcAddress × 1"), delay.report)
        precondition(delay.report.contains("Delay import cached: 42, 43."), delay.report)
        var delayGuard = [CChar](repeating: 77, count: 32)
        let shortDelay = delayGuard.withUnsafeMutableBufferPointer {
            winpad_run_delay_sample($0.baseAddress, 9)
        }
        precondition(shortDelay == 0 && delayGuard[8] == 0 && delayGuard.dropFirst(9).allSatisfy { $0 == 77 })
        precondition(winpad_run_delay_sample(nil, 0) == -1)
        print("Delay import sample: \(delay.report)")

        let bound = Interpreter.runBoundSample()
        precondition(bound.status == 0 && bound.frame == nil, bound.report)
        let boundLines = bound.report.components(separatedBy: "\n")
        precondition(boundLines.contains("Exit code 0") && boundLines.contains("178 Interpreter steps, 1 thread(s)"), bound.report)
        precondition(boundLines.contains("LoadLibraryA × 1") && boundLines.contains("GetProcAddress × 1"), bound.report)
        precondition(bound.report.contains("Bound reservation cached: 42, 43; guest headers OK."), bound.report)
        var boundGuard = [CChar](repeating: 77, count: 32)
        let shortBound = boundGuard.withUnsafeMutableBufferPointer {
            winpad_run_bound_sample($0.baseAddress, 9)
        }
        precondition(shortBound == 0 && boundGuard[8] == 0 && boundGuard.dropFirst(9).allSatisfy { $0 == 77 })
        precondition(winpad_run_bound_sample(nil, 0) == -1)
        print("Bound reservation sample: \(bound.report)")

        // The original guest reacts to a finite typed input sequence.
        // Compare the Swift/C bridge results; no SwiftUI mock is involved.
        let inputA = Interpreter.runInputSample(key: 0x41, x: 140, y: 90)
        let aCompiled = Interpreter.runInputSample(key: 0x41, x: 140, y: 90, mode: .compiledSample)
        let aBlock = Interpreter.runInputSample(key: 0x41, x: 140, y: 90, mode: .blockSample)
        checkBlock(aBlock, against: inputA, aot: aCompiled)
        let inputB = Interpreter.runInputSample(key: 0x42, x: 240, y: 130)
        let bCompiled = Interpreter.runInputSample(key: 0x42, x: 240, y: 130, mode: .compiledSample)
        let bBlock = Interpreter.runInputSample(key: 0x42, x: 240, y: 130, mode: .blockSample)
        checkBlock(bBlock, against: inputB, aot: bCompiled)
        for result in [inputA, aCompiled, aBlock, inputB, bCompiled, bBlock] {
            precondition(result.status == 1 && result.report.contains("Exit code 0"), result.report)
            precondition(result.report.contains("BeginPaint × 4") && result.report.contains("SetPixelV × 17103"), result.report)
        }
        guard let a = inputA.frame, let b = inputB.frame else { fatalError("No input sample frame") }
        precondition(a.count == 320 * 200 * 4 && b.count == a.count)
        precondition(aCompiled.frame == a && bCompiled.frame == b && aBlock.frame == a && bBlock.frame == b && a != b)
        func pixel(_ frame: [UInt8], _ x: Int, _ y: Int) -> [UInt8] {
            let offset = (y * 320 + x) * 4
            return Array(frame[offset..<offset + 4])
        }
        precondition(pixel(a, 10, 10) == [0x24, 0xc8, 0xff, 0xff])
        precondition(pixel(b, 10, 10) == [0xd8, 0xc0, 0x40, 0xff])
        precondition(pixel(a, 140, 90) == [0, 0xff, 0, 0xff])
        precondition(pixel(b, 240, 130) == [0, 0xff, 0, 0xff])
        let invalidInput = Interpreter.runInputSample(key: 0x41, x: 320, y: 0)
        precondition(invalidInput.status == -1 && invalidInput.frame == nil)
        print("Swift input bridge: original guest frame parity and distinct inputs in Interpreter, AOT and Block.")

        // Exercise the C boundary directly with a short report and pixel buffer.
        let drawing = try Data(contentsOf: URL(fileURLWithPath: "fixtures/draw.exe"))
        var report = [CChar](repeating: 77, count: 32)
        var pixels = [UInt8](repeating: 33, count: 2)
        let status = drawing.withUnsafeBytes { (input: UnsafeRawBufferPointer) in
            winpad_run(input.bindMemory(to: UInt8.self).baseAddress, input.count, &report, 9, &pixels, 1)
        }
        precondition(status == -1 && report[8] == 0 && report.dropFirst(9).allSatisfy { $0 == 77 })
        precondition(pixels == [33, 33])
        print("Swift bridge: short output buffers rejected without overwriting their guards.")

        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try Data([1, 2, 3, 4]).write(to: tmp, options: .withoutOverwriting)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let invalid = try Interpreter.run(url: tmp)
        precondition(invalid.status < 0 && !invalid.report.isEmpty && invalid.frame == nil)
        // A changed reserved DOS header byte still yields a usable PE. Only
        // exact inputs from the build may select the compiled implementation.
        var variant = try Data(contentsOf: URL(fileURLWithPath: "fixtures/hello.exe"))
        variant[32] ^= 1
        try variant.write(to: tmp)
        let imported = try Interpreter.run(url: tmp)
        precondition(imported.status == 0 && imported.report.contains("Hello from Windows ARM64!"))
        let unknown = try Interpreter.run(url: tmp, mode: .compiledSample)
        precondition(unknown.status < 0 && unknown.frame == nil)
        print("Swift bridge: altered sample accepted by interpreter, rejected by AOT.")
        let handle = try FileHandle(forWritingTo: tmp)
        defer { try? handle.close() }
        try handle.truncate(atOffset: 0)
        do { _ = try Interpreter.run(url: tmp); fatalError("Accepted empty file") }
        catch Interpreter.LoadError.empty {}
        try handle.truncate(atOffset: UInt64(Interpreter.fileLimit + 1))
        do { _ = try Interpreter.run(url: tmp); fatalError("Accepted oversized file") }
        catch Interpreter.LoadError.tooLarge {}
        print("Swift bridge: 64,000 pixels matched, invalid, empty and oversized files rejected.")
    }
}

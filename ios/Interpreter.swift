
import Foundation

struct RunResult: Sendable {
    let status: Int32
    let report: String
    let frame: [UInt8]?
}

/// Owns the input file only for the duration of a read. No URL, file handle or
/// security-scoped capability is sent across the guest boundary.
enum Interpreter {
    static let width = 320
    static let height = 200
    static let fileLimit = 32 * 1024 * 1024

    /// ABI values for the limited original bundled-sample bridge.
    /// Portable block execution is interpretation, not native JIT.
    enum Mode: Int32, Sendable, Hashable {
        case interpreter = 0
        case compiledSample = 1
        case blockSample = 2
        case hybrid = 4
    }

    enum LoadError: LocalizedError {
        case empty, tooLarge, notRegular

        var errorDescription: String? {
            switch self {
            case .empty: return "This file is empty."
            case .tooLarge: return "Choose an executable no larger than 32 MiB."
            case .notRegular: return "Choose a regular file."
            }
        }
    }

    static func run(url: URL, mode: Mode = .interpreter) throws -> RunResult {
        let launch = switch mode {
        case .interpreter: winpad_run
        case .compiledSample: winpad_run_aot
        case .blockSample: winpad_run_block
        case .hybrid: winpad_run_hybrid
        }
        let bytes = try load(url)
        var report = [CChar](repeating: 0, count: 65_536)
        var pixels = [UInt8](repeating: 0, count: width * height * 4)
        let status = bytes.withUnsafeBytes { (input: UnsafeRawBufferPointer) -> Int32 in
            report.withUnsafeMutableBufferPointer { text in
                pixels.withUnsafeMutableBufferPointer { bgra in
                    launch(input.bindMemory(to: UInt8.self).baseAddress, input.count,
                               text.baseAddress, text.count, bgra.baseAddress, bgra.count)
                }
            }
        }
        let output = String(decoding: report.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return RunResult(status: status, report: output, frame: status == 1 ? pixels : nil)
    }

    static func runLinkedSample(mode: Mode = .interpreter) -> RunResult {
        var report = [CChar](repeating: 0, count: 65_536)
        let status = report.withUnsafeMutableBufferPointer { text in
            winpad_run_linked_sample(mode.rawValue, text.baseAddress, text.count)
        }
        let output = String(decoding: report.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return RunResult(status: status, report: output, frame: nil)
    }

    static func runAttachSample(mode: Mode = .interpreter) -> RunResult {
        var report = [CChar](repeating: 0, count: 65_536)
        let status = report.withUnsafeMutableBufferPointer { text in
            winpad_run_attach_sample(mode.rawValue, text.baseAddress, text.count)
        }
        let output = String(decoding: report.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return RunResult(status: status, report: output, frame: nil)
    }

    static func runTLSSample(mode: Mode = .interpreter) -> RunResult {
        var report = [CChar](repeating: 0, count: 65_536)
        let status = report.withUnsafeMutableBufferPointer { text in
            winpad_run_tls_sample(mode.rawValue, text.baseAddress, text.count)
        }
        let output = String(decoding: report.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return RunResult(status: status, report: output, frame: nil)
    }

    static func runDelaySample() -> RunResult {
        var report = [CChar](repeating: 0, count: 65_536)
        let status = report.withUnsafeMutableBufferPointer { text in
            winpad_run_delay_sample(text.baseAddress, text.count)
        }
        let output = String(decoding: report.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return RunResult(status: status, report: output, frame: nil)
    }

    static func runBoundSample() -> RunResult {
        var report = [CChar](repeating: 0, count: 65_536)
        let status = report.withUnsafeMutableBufferPointer { text in
            winpad_run_bound_sample(text.baseAddress, text.count)
        }
        let output = String(decoding: report.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return RunResult(status: status, report: output, frame: nil)
    }

    static func runInputSample(
        key: UInt8, x: UInt16, y: UInt16, mode: Mode = .interpreter
    ) -> RunResult {
        var report = [CChar](repeating: 0, count: 65_536)
        var pixels = [UInt8](repeating: 0, count: width * height * 4)
        let status = report.withUnsafeMutableBufferPointer { text in
            pixels.withUnsafeMutableBufferPointer { bgra in
                winpad_run_input_sample(mode.rawValue, key, x, y,
                                        text.baseAddress, text.count, bgra.baseAddress, bgra.count)
            }
        }
        let output = String(decoding: report.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return RunResult(status: status, report: output, frame: status == 1 ? pixels : nil)
    }

    private static func load(_ url: URL) throws -> Data {
        #if os(iOS)
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        #endif
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true else { throw LoadError.notRegular }
        guard (values.fileSize ?? 0) <= fileLimit else { throw LoadError.tooLarge }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        // Check again while reading in case the size changes or is unavailable.
        var bytes = Data()
        while let chunk = try file.read(upToCount: min(1024 * 1024, fileLimit + 1 - bytes.count)),
              !chunk.isEmpty {
            bytes.append(chunk)
            guard bytes.count <= fileLimit else { throw LoadError.tooLarge }
        }
        guard !bytes.isEmpty else { throw LoadError.empty }
        return bytes
    }
}

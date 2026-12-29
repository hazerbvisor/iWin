import Foundation
import Dispatch
#if os(Linux)
import FoundationNetworking

// Linux has no CryptoKit. Stream through the system SHA-256 tool for these
// tests only. Apple hosts build and exercise the actual CryptoKit path.
struct SHA256 {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()

    init() {
        process.executableURL = URL(fileURLWithPath: "/usr/bin/sha256sum")
        process.standardInput = input
        process.standardOutput = output
        try! process.run()
    }
    mutating func update(data: Data) { try! input.fileHandleForWriting.write(contentsOf: data) }
    func finalize() -> [UInt8] {
        try! input.fileHandleForWriting.close()
        process.waitUntilExit()
        precondition(process.terminationStatus == 0)
        let hex = Array(output.fileHandleForReading.readDataToEndOfFile().prefix(64))
        return stride(from: 0, to: 64, by: 2).map {
            UInt8(String(decoding: hex[$0...($0 + 1)], as: UTF8.self), radix: 16)!
        }
    }
}
#endif

private let source = URL(string: "https://software.download.prss.microsoft.com/test.iso?q=1")!
private let checksum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

private func mockResponse(_ code: Int, length: Int64, range: String? = nil,
                          etag: String? = nil, encoding: String? = nil, url: URL = source) -> HTTPURLResponse {
    var fields = ["Content-Length": String(length)]
    fields["Content-Range"] = range
    fields["ETag"] = etag
    fields["Content-Encoding"] = encoding
    return HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: fields)!
}

/// Serve an interrupted initial request followed by a successful resume.
/// No DNS, network, real Microsoft URL tokens or ISO bytes are involved.
private final class OfflineMedia: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        guard request.url == source else { fatalError("Unexpected URL") }
        if let range = request.value(forHTTPHeaderField: "Range") {
            precondition(range == "bytes=1-")
            client!.urlProtocol(self, didReceive: mockResponse(206, length: 2, range: "bytes 1-2/3"), cacheStoragePolicy: .notAllowed)
            client!.urlProtocol(self, didLoad: Data("bc".utf8))
            client!.urlProtocolDidFinishLoading(self)
        } else {
            client!.urlProtocol(self, didReceive: mockResponse(200, length: 3), cacheStoragePolicy: .notAllowed)
            client!.urlProtocol(self, didLoad: Data("a".utf8))
            client!.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
        }
    }
}

private let fixtureTag = "\"stable-fixture\""
private let cancellationStarted = DispatchSemaphore(value: 0)
private func rangeURL(_ mode: String) -> URL {
    URL(string: "https://software-download.microsoft.com/offline.iso?\(mode)")!
}

/// All traffic stays inside a URLProtocol fixture. The public-looking hostname
/// is only used to exercise the actual production allowlist, not DNS or HTTP.
private final class OfflineRangeMedia: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        guard let url = request.url, MediaPolicy.allowed(url), let mode = url.query else {
            fatalError("Unexpected offline fixture URL")
        }
        precondition(request.value(forHTTPHeaderField: "Accept-Encoding") == "identity")
        let range = request.value(forHTTPHeaderField: "Range")
        let validator = request.value(forHTTPHeaderField: "If-Range")
        let data = Data("abc".utf8)
        func respond(_ code: Int, length: Int64, contentRange: String? = nil,
                     tag: String? = nil, body: Data = Data(), interrupted: Bool = false) {
            client!.urlProtocol(self, didReceive: mockResponse(code, length: length,
                range: contentRange, etag: tag, url: url), cacheStoragePolicy: .notAllowed)
            if !body.isEmpty { client!.urlProtocol(self, didLoad: body) }
            if interrupted { client!.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost)) }
            else { client!.urlProtocolDidFinishLoading(self) }
        }
        if range == "bytes=0-0", validator == nil {
            switch mode {
            case "denied403": respond(403, length: 1)
            case "denied429": respond(429, length: 1)
            case "fallback":
                // A server ignoring Range: the probe must stop before the full body.
                respond(200, length: 3, body: data)
            case "noValidator":
                respond(206, length: 1, contentRange: "bytes 0-0/3", body: data.prefix(1))
            case "switch":
                fatalError("Switching off parallel should resume only the known contiguous prefix")
            default:
                respond(206, length: 1, contentRange: "bytes 0-0/3", tag: fixtureTag, body: data.prefix(1))
            }
            return
        }
        if range == nil {
            precondition(mode == "fallback" || mode == "noValidator", "Unexpected sequential fallback")
            respond(200, length: 3, body: data)
            return
        }
        if range == "bytes=2-" {
            precondition(mode == "switch" && validator == nil)
            respond(206, length: 1, contentRange: "bytes 2-2/3", body: data.suffix(1))
            return
        }
        precondition(validator == fixtureTag, "Missing If-Range validator")
        if mode == "cancel" {
            let start: Int64 = range == "bytes=0-1" ? 0 : 2
            precondition(range == "bytes=0-1" || range == "bytes=2-2")
            let end: Int64 = start == 0 ? 1 : 2
            // Supply validated headers but keep the body pending until cancellation.
            client!.urlProtocol(self, didReceive: mockResponse(206, length: end - start + 1,
                range: "bytes \(start)-\(end)/3", etag: fixtureTag, url: url), cacheStoragePolicy: .notAllowed)
            cancellationStarted.signal()
            return
        }
        switch range {
        case "bytes=0-1":
            precondition(mode != "resume", "A completed range was requested again")
            if mode == "chunkDenied" { respond(429, length: 1); return }
            let interrupted = mode == "interrupt"
            respond(206, length: 2, contentRange: "bytes 0-1/3", tag: fixtureTag,
                    body: interrupted ? data.prefix(1) : data.prefix(2), interrupted: interrupted)
        case "bytes=2-2":
            let interrupted = mode == "interrupt"
            let last = mode == "mismatch" ? Data("d".utf8) : data.suffix(1)
            respond(206, length: 1, contentRange: "bytes 2-2/3", tag: fixtureTag,
                    body: interrupted ? Data() : last, interrupted: interrupted)
        default: fatalError("Unexpected bounded range")
        }
    }
}

private final class OfflineNineRanges: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        guard let url = request.url, url == rangeURL("nine"),
              let value = request.value(forHTTPHeaderField: "Range"),
              value.hasPrefix("bytes=") else { fatalError("Unexpected nine-range request") }
        let fields = value.dropFirst("bytes=".count).split(separator: "-")
        guard fields.count == 2, let n = Int(fields[0]), fields[0] == fields[1], (0..<9).contains(n) else {
            fatalError("Expected a bounded single-byte chunk")
        }
        let tag = request.value(forHTTPHeaderField: "If-Range")
        precondition((tag == nil && n == 0) || tag == fixtureTag)
        client!.urlProtocol(self, didReceive: mockResponse(206, length: 1, range: "bytes \(n)-\(n)/9",
            etag: fixtureTag, url: url), cacheStoragePolicy: .notAllowed)
        client!.urlProtocol(self, didLoad: Data([UInt8(97 + n)]))
        client!.urlProtocolDidFinishLoading(self)
    }
}

private func rejects(_ body: () throws -> Void) -> Bool {
    do { try body(); return false } catch { return true }
}

@main
struct MediaTests {
    static func main() async throws {
        precondition(MediaPolicy.digest(" \(checksum.uppercased())\n") == checksum)
        for hash in ["", String(checksum.dropFirst()), String(repeating: "g", count: 64), "../" + checksum] {
            precondition(MediaPolicy.digest(hash) == nil)
        }
        precondition(MediaPolicy.allowed(source))
        for bad in ["http://download.microsoft.com/test.iso", "https://download.microsoft.com.invalid/test.iso",
                    "https://download.microsoft.com:8181/test.iso", "https://foo@download.microsoft.com/test.iso",
                    "https://download.microsoft.com/a.html", "https://invalid/?download.microsoft.com/test.iso"] {
            precondition(!MediaPolicy.allowed(URL(string: bad)))
        }
        let good = mockResponse(206, length: 2, range: "bytes 1-2/3")
        precondition((try? MediaPolicy.total(good, offset: 1)) == 3)
        let done = mockResponse(416, length: 0, range: "bytes */3")
        precondition((try? MediaPolicy.total(done, offset: 3)) == 3)
        for bad in [mockResponse(200, length: 3), mockResponse(206, length: 1, range: "bytes 0-0/2"),
                    mockResponse(206, length: 2, range: "bytes 1-2/4"), mockResponse(206, length: Int64.max),
                    mockResponse(403, length: 3), done] {
            precondition((try? MediaPolicy.total(bad, offset: 1)) == nil)
        }

        let supported = try MediaPolicy.probeSupport(mockResponse(206, length: 1, range: "bytes 0-0/3", etag: fixtureTag))
        precondition(supported == .supported(total: 3, etag: fixtureTag))
        precondition((try? MediaPolicy.probeSupport(mockResponse(200, length: 3))) == .noRange)
        precondition((try? MediaPolicy.probeSupport(mockResponse(206, length: 1, range: "bytes 0-0/3", etag: "W/\"weak\""))) == .noValidator)
        for bad in [mockResponse(206, length: 2, range: "bytes 0-0/3", etag: fixtureTag),
                    mockResponse(206, length: 1, range: "bytes 1-1/3", etag: fixtureTag),
                    mockResponse(206, length: 1, range: "bytes 0-0/0", etag: fixtureTag),
                    mockResponse(206, length: 1, range: "bytes 0-0/3", etag: fixtureTag, encoding: "gzip"),
                    mockResponse(403, length: 1), mockResponse(429, length: 1)] {
            precondition(rejects { _ = try MediaPolicy.probeSupport(bad) })
        }
        let bounded = try MediaPolicy.rangeRequest(source, interval: 1...2, etag: fixtureTag)
        precondition(bounded.value(forHTTPHeaderField: "Range") == "bytes=1-2")
        precondition(bounded.value(forHTTPHeaderField: "If-Range") == fixtureTag)
        try MediaPolicy.requireRange(mockResponse(206, length: 2, range: "bytes 1-2/3", etag: fixtureTag),
                                     interval: 1...2, total: 3, etag: fixtureTag)
        for bad in [mockResponse(206, length: 2, range: "bytes 1-2/4", etag: fixtureTag),
                    mockResponse(206, length: 1, range: "bytes 1-2/3", etag: fixtureTag),
                    mockResponse(206, length: 2, range: "bytes 1-2/3", etag: "\"changed\""),
                    mockResponse(206, length: 2, range: "bytes 1-2/3", etag: fixtureTag, encoding: "gzip"),
                    mockResponse(206, length: 2, range: "bytes 1-2/3", etag: fixtureTag,
                                 url: URL(string: "https://example.com/offline.iso")!),
                    mockResponse(200, length: 3, etag: fixtureTag),
                    mockResponse(403, length: 1), mockResponse(429, length: 1)] {
            precondition(rejects { try MediaPolicy.requireRange(bad, interval: 1...2, total: 3, etag: fixtureTag) })
        }
        var plan = ISOChunkPlan(total: 5, etag: fixtureTag, chunkSize: 2)
        precondition(plan.valid(expectedChunkSize: 2) && plan.count == 3)
        precondition(plan.interval(0) == 0...1 && plan.interval(1) == 2...3 && plan.interval(2) == 4...4)
        plan.completed = [1]; precondition(plan.valid(expectedChunkSize: 2) && plan.contiguousBytes == 0 && plan.completedBytes == 2)
        plan.completed = [0, 1]; precondition(plan.valid(expectedChunkSize: 2) && plan.contiguousBytes == 4)
        plan.completed = [0, 0]; precondition(!plan.valid(expectedChunkSize: 2))
        plan.completed = [3]; precondition(!plan.valid(expectedChunkSize: 2))
        print("PASS strict bounded HTTP metadata and range plan invariants")

        let files = FileManager.default
        let root = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try files.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? files.removeItem(at: root) }
        let sample = root.appendingPathComponent("sample.iso")
        try Data().write(to: sample)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [OfflineMedia.self]
        func fetch() async throws {
            try await ISOTransfer.download(source, to: sample, progress: { _,_,_ in }, configuration: configuration)
        }
        do { try await fetch(); fatalError("Expected interrupted download") } catch {}
        precondition((try? Data(contentsOf: sample)) == Data("a".utf8))
        try await fetch()
        precondition((try? Data(contentsOf: sample)) == Data("abc".utf8))
        print("PASS media link, SHA-256 format, HTTP range validation, interrupted download and resume")
        #if canImport(CryptoKit) || (os(Linux) && MEDIA_TESTS)
        let store = MediaStore(root: root.appendingPathComponent("private"), configuration: configuration)
        let saved = await store.destination
        do {
            try await store.stage(.download(source), hash: checksum) { _,_,_ in }
            fatalError("Expected interruption at the app entry point")
        } catch {}
        precondition(!files.fileExists(atPath: saved.path))
        let restarted = MediaStore(root: root.appendingPathComponent("private"), configuration: configuration)
        try await restarted.stage(.download(source), hash: checksum) { _,_,_ in }
        precondition((try? Data(contentsOf: saved)) == Data("abc".utf8))
        print("PASS media store download, restart, resume and checksum verification")
        #if MEDIA_BRIDGE_TESTS
        do {
            _ = try await restarted.inspect()
            fatalError("Expected inspection to reject a three-byte image")
        } catch let error as MediaError {
            precondition(!error.localizedDescription.isEmpty)
            precondition(error.localizedDescription != "Wait for the ISO to finish verification.")
        }
        print("PASS Rust media inspection rejects checksum-matched non-ISO bytes")
        #endif
        try await store.stage(.file(sample), hash: checksum) { _,_,_ in }
        precondition((try? Data(contentsOf: saved)) == Data("abc".utf8))
        try Data("bad".utf8).write(to: sample)
        do {
            try await store.stage(.file(sample), hash: checksum) { _,_,_ in }
            fatalError("Expected mismatch")
        } catch let error as MediaError {
            precondition(error.localizedDescription.contains("mismatch"))
        }
        precondition((try? Data(contentsOf: saved)) == Data("abc".utf8))
        precondition((try? Data(contentsOf: sample)) == Data("bad".utf8))
        try Data("abc".utf8).write(to: sample)
        try await store.stage(.file(sample), hash: checksum) { _,_,_ in }
        precondition((try? files.contentsOfDirectory(atPath: saved.deletingLastPathComponent().path)) == [saved.lastPathComponent])
        print("PASS media staging, checksum mismatch, preservation and replacement")
        let unrelated = saved.deletingLastPathComponent().appendingPathComponent("unrelated")
        try Data("untouched".utf8).write(to: unrelated)
        try await store.clear()
        precondition((try? Data(contentsOf: unrelated)) == Data("untouched".utf8))
        precondition(!files.fileExists(atPath: saved.path))
        precondition(files.fileExists(atPath: sample.path))
        print("PASS media cleanup preserves original file and unrelated data")

        let rangeConfiguration = URLSessionConfiguration.ephemeral
        rangeConfiguration.protocolClasses = [OfflineRangeMedia.self]
        let parallelRoot = root.appendingPathComponent("parallel")
        let rangeStore = MediaStore(root: parallelRoot, configuration: rangeConfiguration, rangeChunkSize: 2)
        let parallelSaved = await rangeStore.destination
        let stagePath = parallelRoot.appendingPathComponent(checksum + ".partial")
        let statePath = ParallelISOTransfer.manifest(for: stagePath)
        try await rangeStore.stage(.parallelDownload(rangeURL("full")), hash: checksum) { _,_,_ in }
        precondition((try? Data(contentsOf: parallelSaved)) == Data("abc".utf8))
        precondition(!files.fileExists(atPath: stagePath.path) && !files.fileExists(atPath: statePath.path))

        // Both synthetic requests fail before completing a range.
        do {
            try await rangeStore.stage(.parallelDownload(rangeURL("interrupt")), hash: checksum) { _,_,_ in }
            fatalError("Expected interrupted bounded response")
        } catch {}
        let interruptedPlan = try JSONDecoder().decode(ISOChunkPlan.self, from: Data(contentsOf: statePath))
        precondition(interruptedPlan.completed.isEmpty)
        precondition((try? Data(contentsOf: parallelSaved)) == Data("abc".utf8))
        try await rangeStore.stage(.parallelDownload(rangeURL("full")), hash: checksum) { _,_,_ in }
        precondition(!files.fileExists(atPath: statePath.path))

        // An actual cancellation, synchronized with the synthetic pending body.
        let cancelling = Task {
            try await rangeStore.stage(.parallelDownload(rangeURL("cancel")), hash: checksum) { _,_,_ in }
        }
        let started = await Task.detached { cancellationStarted.wait(timeout: .now() + 10) == .success }.value
        precondition(started, "The offline cancellable response never started.")
        cancelling.cancel()
        do { try await cancelling.value; fatalError("Expected cancelled transfer") }
        catch { precondition(cancelling.isCancelled) }
        let cancelledPlan = try JSONDecoder().decode(ISOChunkPlan.self, from: Data(contentsOf: statePath))
        precondition(cancelledPlan.completed.isEmpty)
        try await rangeStore.stage(.parallelDownload(rangeURL("full")), hash: checksum) { _,_,_ in }
        precondition(!files.fileExists(atPath: statePath.path))

        // Seed one synchronized complete range. A resume must skip it.
        var prefix = ISOChunkPlan(total: 3, etag: fixtureTag, chunkSize: 2)
        prefix.completed = [0]
        func seedPrefix() throws {
            try Data([0x61, 0x62, 0]).write(to: stagePath)
            try JSONEncoder().encode(prefix).write(to: statePath, options: .atomic)
        }
        try seedPrefix()
        let resumedRangeStore = MediaStore(root: parallelRoot, configuration: rangeConfiguration, rangeChunkSize: 2)
        try await resumedRangeStore.stage(.parallelDownload(rangeURL("resume")), hash: checksum) { _,_,_ in }
        precondition((try? Data(contentsOf: parallelSaved)) == Data("abc".utf8))
        precondition(!files.fileExists(atPath: statePath.path))
        try seedPrefix()
        try await rangeStore.stage(.download(rangeURL("switch")), hash: checksum) { _,_,_ in }
        precondition((try? Data(contentsOf: parallelSaved)) == Data("abc".utf8))
        precondition(!files.fileExists(atPath: statePath.path))

        for mode in ["fallback", "noValidator"] {
            try await rangeStore.stage(.parallelDownload(rangeURL(mode)), hash: checksum) { _,_,_ in }
            precondition((try? Data(contentsOf: parallelSaved)) == Data("abc".utf8))
            precondition(!files.fileExists(atPath: statePath.path))
        }
        for (mode, expected) in [("denied403", "refused"), ("denied429", "rate-limited")] {
            do {
                try await rangeStore.stage(.parallelDownload(rangeURL(mode)), hash: checksum) { _,_,_ in }
                fatalError("Expected explicit refusal without fallback")
            } catch {
                precondition(error.localizedDescription.contains(expected))
            }
            try await rangeStore.discard(checksum)
            precondition((try? Data(contentsOf: parallelSaved)) == Data("abc".utf8))
        }
        do {
            try await rangeStore.stage(.parallelDownload(rangeURL("chunkDenied")), hash: checksum) { _,_,_ in }
            fatalError("Expected a rate-limited chunk to stop the batch")
        } catch {
            precondition(error.localizedDescription.contains("rate-limited"))
        }
        try await rangeStore.discard(checksum)
        try seedPrefix()
        try await rangeStore.stage(.parallelDownload(rangeURL("fallback")), hash: checksum) { _,_,_ in }
        precondition((try? Data(contentsOf: parallelSaved)) == Data("abc".utf8))
        precondition(!files.fileExists(atPath: statePath.path))
        do {
            try await rangeStore.stage(.parallelDownload(rangeURL("mismatch")), hash: checksum) { _,_,_ in }
            fatalError("Expected whole-image checksum mismatch")
        } catch {
            precondition(error.localizedDescription.contains("mismatch"))
        }
        precondition((try? Data(contentsOf: parallelSaved)) == Data("abc".utf8))
        precondition(!files.fileExists(atPath: stagePath.path) && !files.fileExists(atPath: statePath.path))
        try seedPrefix()
        try await rangeStore.discard(checksum)
        precondition(!files.fileExists(atPath: stagePath.path) && !files.fileExists(atPath: statePath.path))
        let nineConfig = URLSessionConfiguration.ephemeral
        nineConfig.protocolClasses = [OfflineNineRanges.self]
        let nineStore = MediaStore(root: root.appendingPathComponent("nine"), configuration: nineConfig, rangeChunkSize: 1)
        let nineSaved = await nineStore.destination
        try await nineStore.stage(.parallelDownload(rangeURL("nine")), hash: "19cc02f26df43cc571bc9ed7b0c4d29224a3ec229529221725ef76d021c8326f") { _,_,_ in }
        precondition((try? Data(contentsOf: nineSaved)) == Data("abcdefghi".utf8))
        print("PASS offline nine-chunk refill and real task cancellation")
        print("PASS offline bounded transfer, interrupted resume, verified-prefix switch, fallback, refusals and atomic checksum preservation")
        #endif
    }
}

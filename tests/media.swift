import Foundation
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

private func mockResponse(_ code: Int, length: Int64, range: String? = nil) -> HTTPURLResponse {
    var fields = ["Content-Length": String(length)]
    fields["Content-Range"] = range
    return HTTPURLResponse(url: source, statusCode: code, httpVersion: "HTTP/1.1", headerFields: fields)!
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
        #endif
    }
}

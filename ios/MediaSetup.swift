import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif
#if os(iOS)
import SwiftUI
import UniformTypeIdentifiers
#endif

struct MediaError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

/// Pure policy shared by the form, the HTTP delegate and host-side checks.
enum MediaPolicy {
    static let limit: Int64 = 16 * 1024 * 1024 * 1024
    static let hosts = [
        "software.download.prss.microsoft.com", "software-download.microsoft.com",
        "download.microsoft.com"
    ]

    static func digest(_ text: String) -> String? {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard value.utf8.count == 64, value.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
            return nil
        }
        return value.lowercased()
    }

    static func allowed(_ url: URL?) -> Bool {
        guard let url, url.scheme?.lowercased() == "https", url.user == nil, url.password == nil,
              url.fragment == nil, url.port == nil || url.port == 443,
              let host = url.host?.lowercased(), hosts.contains(host),
              url.pathExtension.lowercased() == "iso" else { return false }
        return true
    }

    static func request(_ url: URL, offset: Int64) throws -> URLRequest {
        guard allowed(url), (0...limit).contains(offset) else {
            throw MediaError("Use a direct Microsoft ISO link or import the ISO from Files.")
        }
        var request = URLRequest(url: url)
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        if offset > 0 { request.setValue("bytes=\(offset)-", forHTTPHeaderField: "Range") }
        return request
    }

    /// No automatic retries or provider fallback for a refused or rate-limited request.
    static func rejectDenial(_ response: HTTPURLResponse) throws {
        if response.statusCode == 403 {
            throw MediaError("The Microsoft download link was refused or expired. Get a fresh official link.")
        }
        if response.statusCode == 429 {
            throw MediaError("The Microsoft server rate-limited the download. Wait before retrying.")
        }
    }

    static func decimal(_ text: String?) -> Int64? {
        guard let text, !text.isEmpty, text.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return Int64(text)
    }

    // Restrict the opaque validator to a bounded, strong, quoted ASCII ETag.
    // Weak validators and missing validators use sequential transfer instead.
    static func strongTag(_ text: String?) -> String? {
        guard let text else { return nil }
        let bytes = Array(text.utf8)
        guard bytes.count >= 2, bytes.count <= 1024, bytes.first == 34, bytes.last == 34,
              bytes.dropFirst().dropLast().allSatisfy({ $0 == 33 || (35...126).contains($0) }) else { return nil }
        return text
    }

    enum RangeSupport: Equatable, Sendable {
        case supported(total: Int64, etag: String)
        case noRange
        case noValidator
    }

    static func rangeRequest(_ url: URL, interval: ClosedRange<Int64>, etag: String? = nil) throws -> URLRequest {
        guard allowed(url), interval.lowerBound >= 0, interval.upperBound < limit,
              etag == nil || strongTag(etag) != nil else {
            throw MediaError("Invalid Microsoft ISO range request.")
        }
        var request = URLRequest(url: url)
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        request.setValue("bytes=\(interval.lowerBound)-\(interval.upperBound)", forHTTPHeaderField: "Range")
        if let etag { request.setValue(etag, forHTTPHeaderField: "If-Range") }
        return request
    }

    static func probeSupport(_ response: HTTPURLResponse) throws -> RangeSupport {
        let invalid = MediaError("Unexpected Microsoft range response. Check the link.")
        guard allowed(response.url) else { throw invalid }
        try rejectDenial(response)
        guard (response.value(forHTTPHeaderField: "Content-Encoding") ?? "identity").lowercased() == "identity",
              let length = decimal(response.value(forHTTPHeaderField: "Content-Length")),
              length > 0, length <= limit else { throw invalid }
        let header = response.value(forHTTPHeaderField: "Content-Range")
        if response.statusCode == 200, header == nil { return .noRange }
        guard response.statusCode == 206, length == 1, let header,
              header.hasPrefix("bytes 0-0/"),
              let total = decimal(String(header.dropFirst("bytes 0-0/".count))),
              total > 0, total <= limit, header == "bytes 0-0/\(total)" else { throw invalid }
        guard let tag = strongTag(response.value(forHTTPHeaderField: "ETag")) else { return .noValidator }
        return .supported(total: total, etag: tag)
    }

    static func requireRange(_ response: HTTPURLResponse, interval: ClosedRange<Int64>,
                             total: Int64, etag: String) throws {
        let invalid = MediaError("The Microsoft range response changed or did not match the request. The partial transfer was kept.")
        guard allowed(response.url) else { throw invalid }
        try rejectDenial(response)
        guard interval.lowerBound >= 0, interval.upperBound < total, total <= limit,
              response.statusCode == 206, strongTag(etag) != nil,
              strongTag(response.value(forHTTPHeaderField: "ETag")) == etag,
              (response.value(forHTTPHeaderField: "Content-Encoding") ?? "identity").lowercased() == "identity",
              decimal(response.value(forHTTPHeaderField: "Content-Length")) == interval.upperBound - interval.lowerBound + 1,
              response.value(forHTTPHeaderField: "Content-Range") == "bytes \(interval.lowerBound)-\(interval.upperBound)/\(total)" else {
            throw invalid
        }
    }

    /// Never append a 200 response to a partial file. A complete partial can
    /// get a 416 after interruption during hashing and must be rehashed.
    static func total(_ response: HTTPURLResponse, offset: Int64) throws -> Int64 {
        let invalid = MediaError("Unexpected server response. Get a fresh link or use Files.")
        guard allowed(response.url), (0...limit).contains(offset) else { throw invalid }
        try rejectDenial(response)
        let range = response.value(forHTTPHeaderField: "Content-Range")
        if response.statusCode == 416, offset > 0, range == "bytes */\(offset)" { return offset }
        guard (response.value(forHTTPHeaderField: "Content-Encoding") ?? "identity").lowercased() == "identity",
              let length = decimal(response.value(forHTTPHeaderField: "Content-Length")),
              length > 0, length <= limit - offset else { throw invalid }
        let total = offset + length
        switch response.statusCode {
        case 200 where offset == 0 && range == nil: return total
        case 206 where range == "bytes \(offset)-\(total - 1)/\(total)": return total
        case 200:
            throw MediaError("This link does not support resume. Discard the partial download or use Files.")
        default: throw invalid
        }
    }
}

typealias MediaProgress = @Sendable (String, Int64, Int64) -> Void

/// One delegate per request. All mutable state is touched only on the
/// session's serial delegate queue, between resume and completion.
final class ISOTransfer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let output: FileHandle
    let offset: Int64
    let progress: MediaProgress
    let completion: CheckedContinuation<Void, Error>
    private var failure: Error?
    private var total: Int64 = 0
    private var received: Int64
    private var completeOnDisk = false

    init(output: FileHandle, offset: Int64, progress: @escaping MediaProgress,
         completion: CheckedContinuation<Void, Error>) {
        self.output = output
        self.offset = offset
        self.received = offset
        self.progress = progress
        self.completion = completion
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        guard let url = request.url else { completionHandler(nil); return }
        completionHandler(try? MediaPolicy.request(url, offset: offset))
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        do {
            guard let http = response as? HTTPURLResponse else { throw MediaError("Expected HTTPS.") }
            total = try MediaPolicy.total(http, offset: offset)
            completeOnDisk = total == offset
            progress("Downloading", received, total)
            completionHandler(completeOnDisk ? .cancel : .allow)
        } catch {
            failure = error
            completionHandler(.cancel)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard failure == nil else { return }
        do {
            guard data.count <= total - received else { throw MediaError("Response exceeded ISO size.") }
            let before = received
            try output.write(contentsOf: data)
            received += Int64(data.count)
            if before >> 22 != received >> 22 || received == total {
                progress("Downloading", received, total)
            }
        } catch {
            failure = error
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let failure { completion.resume(throwing: failure) }
        else if completeOnDisk { completion.resume() }
        else if let error { completion.resume(throwing: error) }
        else if received != total || total == 0 {
            completion.resume(throwing: MediaError("Incomplete download. Resume with the same SHA-256."))
        } else { completion.resume() }
    }

    static func download(_ url: URL, to target: URL, progress: @escaping MediaProgress,
                         configuration: URLSessionConfiguration = .ephemeral) async throws {
        try Task.checkCancellation()
        let output = try FileHandle(forWritingTo: target)
        defer { try? output.close() }
        let offset = Int64(try output.seekToEnd())
        let request = try MediaPolicy.request(url, offset: offset)
        let config = configuration.copy() as! URLSessionConfiguration
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.httpMaximumConnectionsPerHost = 1
        let cancellation = CancelHandle()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                let delegate = ISOTransfer(output: output, offset: offset,
                                           progress: progress, completion: continuation)
                let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
                cancellation.start(session.dataTask(with: request))
                session.finishTasksAndInvalidate()
            }
        } onCancel: { cancellation.cancel() }
        try Task.checkCancellation()
        try output.synchronize()
    }

    // A task can be cancelled before URLSession has been created.
    private final class CancelHandle: @unchecked Sendable {
        private let lock = NSLock()
        private var cancelled = false
        private var task: URLSessionTask?

        func start(_ transfer: URLSessionTask) {
            lock.lock()
            defer { lock.unlock() }
            task = transfer
            transfer.resume()
            if cancelled { transfer.cancel() }
        }

        func cancel() {
            lock.lock()
            defer { lock.unlock() }
            cancelled = true
            task?.cancel()
        }
    }
}

/// Only a bounded, validated manifest may describe noncontiguous staging bytes.
/// No URLs, credentials or final Windows image contents are stored in it.
struct ISOChunkPlan: Codable, Sendable {
    static let defaultChunkSize: Int64 = 64 * 1024 * 1024
    let version: Int
    let total: Int64
    let etag: String
    let chunkSize: Int64
    var completed: [Int]

    init(total: Int64, etag: String, chunkSize: Int64) {
        version = 1
        self.total = total
        self.etag = etag
        self.chunkSize = chunkSize
        completed = []
    }

    // Call computed range functions only after validating the plan.
    var count: Int { Int((total - 1) / chunkSize + 1) }
    func interval(_ index: Int) -> ClosedRange<Int64> {
        precondition(index >= 0 && index < count)
        let start = Int64(index) * chunkSize
        return start...min(total - 1, start + chunkSize - 1)
    }
    func length(_ index: Int) -> Int64 {
        let span = interval(index)
        return span.upperBound - span.lowerBound + 1
    }
    var completedBytes: Int64 { completed.reduce(0) { $0 + length($1) } }
    var contiguousBytes: Int64 {
        var cursor = 0
        for index in completed {
            guard index == cursor else { break }
            cursor += 1
        }
        return min(total, Int64(cursor) * chunkSize)
    }

    func valid(expectedChunkSize: Int64) -> Bool {
        guard version == 1, total > 0, total <= MediaPolicy.limit,
              chunkSize > 0, chunkSize <= ISOChunkPlan.defaultChunkSize, chunkSize == expectedChunkSize,
              MediaPolicy.strongTag(etag) != nil, (total - 1) / chunkSize + 1 <= 4096 else { return false }
        return completed == completed.sorted() && Set(completed).count == completed.count &&
            completed.allSatisfy({ $0 >= 0 && $0 < count })
    }
}

private final class BoundedRangeTransfer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private enum Mode: Sendable {
        case probe
        case chunk(ClosedRange<Int64>, total: Int64, etag: String)

        func request(_ url: URL) throws -> URLRequest {
            switch self {
            case .probe: return try MediaPolicy.rangeRequest(url, interval: 0...0)
            case let .chunk(interval, _, etag): return try MediaPolicy.rangeRequest(url, interval: interval, etag: etag)
            }
        }
    }
    private enum Result: Sendable {
        case probe(MediaPolicy.RangeSupport)
        case chunk
    }

    private let mode: Mode
    private let output: FileHandle?
    private let progress: @Sendable (Int64) -> Void
    private let denied: @Sendable () -> Void
    private let completion: CheckedContinuation<Result, Error>
    private var expected: Int64 = 0
    private var received: Int64 = 0
    private var support: MediaPolicy.RangeSupport?
    private var stoppedAfterHeaders = false
    private var failure: Error?

    private init(mode: Mode, output: FileHandle?, progress: @escaping @Sendable (Int64) -> Void,
                 denied: @escaping @Sendable () -> Void,
                 completion: CheckedContinuation<Result, Error>) {
        self.mode = mode
        self.output = output
        self.progress = progress
        self.denied = denied
        self.completion = completion
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        guard let url = request.url else { completionHandler(nil); return }
        completionHandler(try? mode.request(url))
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        do {
            guard let http = response as? HTTPURLResponse else { throw MediaError("Expected HTTPS.") }
            if http.statusCode == 403 || http.statusCode == 429 { denied() }
            switch mode {
            case .probe:
                let reply = try MediaPolicy.probeSupport(http)
                support = reply
                switch reply {
                case .supported:
                    expected = 1
                case .noRange, .noValidator:
                    // Do not download a full body just to detect unsupported range requests.
                    stoppedAfterHeaders = true
                    completionHandler(.cancel)
                    return
                }
            case let .chunk(interval, total, etag):
                try MediaPolicy.requireRange(http, interval: interval, total: total, etag: etag)
                expected = interval.upperBound - interval.lowerBound + 1
            }
            completionHandler(.allow)
        } catch {
            failure = error
            completionHandler(.cancel)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard failure == nil, !stoppedAfterHeaders else { return }
        do {
            guard expected > 0, Int64(data.count) <= expected - received else {
                throw MediaError("The Microsoft response exceeded its requested range.")
            }
            try output?.write(contentsOf: data)
            received += Int64(data.count)
            progress(received)
        } catch {
            failure = error
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let failure { completion.resume(throwing: failure); return }
        if stoppedAfterHeaders, let support { completion.resume(returning: .probe(support)); return }
        if let error { completion.resume(throwing: error); return }
        guard expected > 0, received == expected else {
            completion.resume(throwing: MediaError("Incomplete range. Resume using the same SHA-256."))
            return
        }
        switch mode {
        case .probe:
            guard let support else { completion.resume(throwing: MediaError("No range response.")); return }
            completion.resume(returning: .probe(support))
        case .chunk: completion.resume(returning: .chunk)
        }
    }

    static func configuration(_ base: URLSessionConfiguration) -> URLSessionConfiguration {
        let config = base.copy() as! URLSessionConfiguration
        config.httpMaximumConnectionsPerHost = 4
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return config
    }

    static func probe(_ url: URL, configuration: URLSessionConfiguration) async throws -> MediaPolicy.RangeSupport {
        let result = try await transfer(url, mode: .probe, output: nil,
                                        progress: { _ in }, denied: {}, configuration: configuration)
        guard case let .probe(support) = result else { throw MediaError("Invalid range probe.") }
        return support
    }

    static func fetch(_ url: URL, target: URL, interval: ClosedRange<Int64>, total: Int64, etag: String,
                      configuration: URLSessionConfiguration, denied: @escaping @Sendable () -> Void,
                      progress: @escaping @Sendable (Int64) -> Void) async throws {
        let output = try FileHandle(forWritingTo: target)
        defer { try? output.close() }
        try output.seek(toOffset: UInt64(interval.lowerBound))
        let result = try await transfer(url, mode: .chunk(interval, total: total, etag: etag),
                                        output: output, progress: progress, denied: denied, configuration: configuration)
        guard case .chunk = result else { throw MediaError("Invalid range completion.") }
        try Task.checkCancellation()
        // The manifest may only mark this range complete after the file is synchronized.
        try output.synchronize()
    }

    private static func transfer(_ url: URL, mode: Mode, output: FileHandle?,
                                 progress: @escaping @Sendable (Int64) -> Void,
                                 denied: @escaping @Sendable () -> Void,
                                 configuration: URLSessionConfiguration) async throws -> Result {
        try Task.checkCancellation()
        let request = try mode.request(url)
        let cancellation = TaskHandle()
        let result = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Result, Error>) in
                let delegate = BoundedRangeTransfer(mode: mode, output: output, progress: progress,
                                                    denied: denied, completion: continuation)
                let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
                cancellation.start(session.dataTask(with: request))
                session.finishTasksAndInvalidate()
            }
        } onCancel: { cancellation.cancel() }
        try Task.checkCancellation()
        return result
    }

    private final class TaskHandle: @unchecked Sendable {
        private let lock = NSLock()
        private var task: URLSessionTask?
        private var cancelled = false
        func start(_ task: URLSessionTask) {
            lock.lock()
            defer { lock.unlock() }
            self.task = task
            task.resume()
            if cancelled { task.cancel() }
        }
        func cancel() {
            lock.lock()
            defer { lock.unlock() }
            cancelled = true
            task?.cancel()
        }
    }
}

/// Single staging file plus a tiny atomic sidecar. A range never counts toward
/// resume until it was fully received, length-checked and synchronized.
enum ParallelISOTransfer {
    private static let maximumConnections = 4

    static func manifest(for target: URL) -> URL {
        target.appendingPathExtension("ranges.json")
    }

    private static func size(_ url: URL) throws -> Int64 {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let count = attributes[.size] as? NSNumber else {
            throw MediaError("Could not measure the partial image.")
        }
        return count.int64Value
    }

    private static func readPlan(_ url: URL, chunkSize: Int64) throws -> ISOChunkPlan {
        let invalid = MediaError("Invalid range resume metadata. Discard the partial download to restart safely.")
        guard try size(url) <= 128 * 1024,
              let plan = try? JSONDecoder().decode(ISOChunkPlan.self, from: Data(contentsOf: url)),
              plan.valid(expectedChunkSize: chunkSize) else { throw invalid }
        return plan
    }

    private static func save(_ plan: ISOChunkPlan, to url: URL) throws {
        try JSONEncoder().encode(plan).write(to: url, options: .atomic)
    }

    private static func resize(_ target: URL, to size: Int64) throws {
        let file = try FileHandle(forWritingTo: target)
        defer { try? file.close() }
        try file.truncate(atOffset: UInt64(size))
        try file.synchronize()
    }

    // Safely exit range mode by retaining only a known contiguous prefix.
    // Remove the sidecar only after sparse/noncontiguous bytes have been truncated.
    private static func sequentialPrefix(_ plan: ISOChunkPlan, target: URL,
                                         sidecar: URL, restart: Bool) throws {
        let length = restart ? 0 : plan.contiguousBytes
        try resize(target, to: length)
        try FileManager.default.removeItem(at: sidecar)
    }

    static func download(_ url: URL, to target: URL, preferParallel: Bool,
                         progress: @escaping MediaProgress, configuration: URLSessionConfiguration,
                         chunkSize: Int64 = ISOChunkPlan.defaultChunkSize) async throws {
        try Task.checkCancellation()
        guard MediaPolicy.allowed(url) else { throw MediaError("Use a direct Microsoft ISO link or import from Files.") }
        let files = FileManager.default
        let sidecar = manifest(for: target)
        var previous: ISOChunkPlan?
        if files.fileExists(atPath: sidecar.path) {
            let plan = try readPlan(sidecar, chunkSize: chunkSize)
            let length = try size(target)
            guard length == plan.total || plan.completed.isEmpty else {
                throw MediaError("The partial image size changed. Discard the partial download to restart safely.")
            }
            if length != plan.total { try resize(target, to: plan.total) }
            if plan.completed.count == plan.count { return } // Whole-file SHA-256 still runs in MediaStore.
            if !preferParallel {
                try sequentialPrefix(plan, target: target, sidecar: sidecar, restart: false)
                try await ISOTransfer.download(url, to: target, progress: progress, configuration: configuration)
                return
            }
            previous = plan
        } else {
            let length = try size(target)
            if !preferParallel || length > 0 {
                // Preserve a sequential download already in progress.
                try await ISOTransfer.download(url, to: target, progress: progress, configuration: configuration)
                return
            }
        }

        let support = try await BoundedRangeTransfer.probe(url,
            configuration: BoundedRangeTransfer.configuration(configuration))
        try Task.checkCancellation()
        var plan: ISOChunkPlan
        switch support {
        case let .supported(total, etag):
            if let previous {
                guard previous.total == total, previous.etag == etag else {
                    throw MediaError("The remote image changed. Discard the partial download to restart safely.")
                }
                plan = previous
            } else {
                plan = ISOChunkPlan(total: total, etag: etag, chunkSize: chunkSize)
                guard plan.valid(expectedChunkSize: chunkSize) else {
                    throw MediaError("The requested range plan is outside the download limits.")
                }
                // Write the metadata before expanding the staging file.
                try save(plan, to: sidecar)
                try resize(target, to: total)
            }
        case .noRange, .noValidator:
            if let previous {
                // A server returning 200 to a bounded request cannot safely resume.
                try sequentialPrefix(previous, target: target, sidecar: sidecar, restart: support == .noRange)
            }
            let fallback = previous != nil && support == .noRange
                ? "Server does not support ranges; restarting with one connection"
                : "Range download unavailable; using one connection"
            progress(fallback, 0, 1)
            try await ISOTransfer.download(url, to: target, progress: progress, configuration: configuration)
            return
        }

        let tracker = RangeProgress(total: plan.total, base: plan.completedBytes, progress: progress)
        let gate = DenialGate()
        let completedSet = Set(plan.completed)
        let missing = (0..<plan.count).filter { !completedSet.contains($0) }
        // Only four live data tasks, no scheduled retries. Throw cancels and joins
        // the in-flight requests before the caller may resume or switch modes.
        try await withThrowingTaskGroup(of: Int.self) { group in
            var next = 0
            var active = 0
            while next < missing.count || active > 0 {
                try Task.checkCancellation()
                while next < missing.count && active < maximumConnections {
                    try gate.check()
                    let index = missing[next]
                    let interval = plan.interval(index)
                    let total = plan.total
                    let etag = plan.etag
                    let config = BoundedRangeTransfer.configuration(configuration)
                    group.addTask {
                        try gate.check()
                        try await BoundedRangeTransfer.fetch(url, target: target, interval: interval,
                            total: total, etag: etag, configuration: config, denied: { gate.stop() }) { received in
                            tracker.update(index: index, received: received)
                        }
                        return index
                    }
                    next += 1
                    active += 1
                }
                guard let index = try await group.next() else {
                    throw MediaError("Range tasks ended before the staging file was complete.")
                }
                active -= 1
                plan.completed.append(index)
                plan.completed.sort()
                try save(plan, to: sidecar)
            }
        }
        try Task.checkCancellation()
        guard plan.completed.count == plan.count, try size(target) == plan.total else {
            throw MediaError("The partial download is incomplete.")
        }
    }

    // Suppress new range scheduling as soon as a 403/429 response is seen.
    // The throwing group then cancels and joins its already in-flight tasks.
    private final class DenialGate: @unchecked Sendable {
        private let lock = NSLock()
        private var stopped = false
        func stop() {
            lock.lock()
            defer { lock.unlock() }
            stopped = true
        }
        func check() throws {
            lock.lock()
            defer { lock.unlock() }
            if stopped {
                throw MediaError("The Microsoft server refused or rate-limited the download. No new ranges were requested.")
            }
        }
    }

    private final class RangeProgress: @unchecked Sendable {
        private let lock = NSLock()
        private let total: Int64
        private let base: Int64
        private let progress: MediaProgress
        private var bytes: [Int: Int64] = [:]
        private var last: Int64

        init(total: Int64, base: Int64, progress: @escaping MediaProgress) {
            self.total = total
            self.base = base
            self.progress = progress
            self.last = base
            progress("Downloading (up to 4 connections)", base, total)
        }
        func update(index: Int, received: Int64) {
            lock.lock()
            defer { lock.unlock() }
            bytes[index] = received
            let count = base + bytes.values.reduce(0, +)
            if count - last >= 4 * 1024 * 1024 || count == total {
                last = count
                progress("Downloading (up to 4 connections)", count, total)
            }
        }
    }
}

#if canImport(CryptoKit) || (os(Linux) && MEDIA_TESTS)
actor MediaStore {
    #if os(iOS)
    static let shared = MediaStore(root: URL.applicationSupportDirectory.appending(path: "WinPadMedia"))
    #endif
    private let root: URL
    private let files = FileManager.default
    private let configuration: URLSessionConfiguration
    private let rangeChunkSize: Int64
    private var active = false

    init(root: URL, configuration: URLSessionConfiguration = .ephemeral,
         rangeChunkSize: Int64 = ISOChunkPlan.defaultChunkSize) {
        self.root = root
        self.configuration = configuration
        self.rangeChunkSize = rangeChunkSize
    }

    enum Source: Sendable {
        case download(URL)
        case parallelDownload(URL)
        case file(URL)
    }

    var destination: URL { root.appending(path: "Windows11_ARM64.iso") }

    func savedSize() -> Int64? {
        guard let size = try? destination.resourceValues(forKeys: [.fileSizeKey]).fileSize else { return nil }
        return Int64(size)
    }

    #if os(iOS) || MEDIA_BRIDGE_TESTS
    /// Only the file committed after a checksum match can reach the Rust reader.
    /// Keep the synchronous call on this actor so clear and stage cannot interleave.
    func inspect() throws -> String {
        guard !active, savedSize() != nil else {
            throw MediaError("Wait for the ISO to finish verification.")
        }
        active = true
        defer { active = false }
        var report = [CChar](repeating: 0, count: 262_144)
        let result = try destination.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { throw MediaError("Cannot open the saved ISO path.") }
            return report.withUnsafeMutableBufferPointer {
                winpad_inspect_media(path, $0.baseAddress, $0.count)
            }
        }
        let text = String(decoding: report.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        guard result == 0 else {
            throw MediaError(text.isEmpty ? "The ISO could not be inspected." : text)
        }
        return text
    }
    #endif

    private func partial(_ digest: String) -> URL { root.appending(path: digest + ".partial") }
    private func manifest(_ digest: String) -> URL { ParallelISOTransfer.manifest(for: partial(digest)) }

    func discard(_ hash: String) throws {
        guard !active, let digest = MediaPolicy.digest(hash) else {
            throw MediaError("Wait for the current transfer to finish and check the SHA-256.")
        }
        for url in [partial(digest), manifest(digest)] where files.fileExists(atPath: url.path) {
            try files.removeItem(at: url)
        }
    }

    /// Only remove files WinPad owns in this dedicated media directory.
    func clear() throws {
        guard !active else { throw MediaError("Stop the transfer before clearing storage.") }
        guard files.fileExists(atPath: root.path) else { return }
        for url in try files.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) {
            let stem = url.deletingPathExtension().lastPathComponent
            let partial = url.pathExtension == "partial" && MediaPolicy.digest(stem) == stem
            let suffix = ".partial.ranges.json"
            let name = url.lastPathComponent
            let digest = String(name.dropLast(suffix.count))
            let state = name.hasSuffix(suffix) && MediaPolicy.digest(digest) == digest
            if partial || state || name == destination.lastPathComponent || name == "import.tmp" {
                try files.removeItem(at: url)
            }
        }
    }

    func stage(_ source: Source, hash: String, progress: @escaping MediaProgress) async throws {
        guard !active else { throw MediaError("Another transfer is still in progress.") }
        guard let digest = MediaPolicy.digest(hash) else { throw MediaError("Expected a SHA-256 digest.") }
        active = true
        defer { active = false }
        try files.createDirectory(at: root, withIntermediateDirectories: true)
        #if !os(Linux)
        var directory = root
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        #endif

        let staging: URL
        let importing: Bool
        switch source {
        case .download, .parallelDownload:
            staging = partial(digest)
            importing = false
        case .file:
            staging = root.appending(path: "import.tmp")
            importing = true
        }
        if importing || !files.fileExists(atPath: staging.path) {
            // A manifest without its staging image can remain after a successful rename.
            // Never use such a manifest to mark ranges complete for a new image.
            if !importing, files.fileExists(atPath: manifest(digest).path) {
                try files.removeItem(at: manifest(digest))
            }
            guard files.createFile(atPath: staging.path, contents: nil) else {
                throw MediaError("Unable to create staging file. Check free space.")
            }
        }
        defer { if importing { try? files.removeItem(at: staging) } }

        let actual: String
        switch source {
        case .download(let url), .parallelDownload(let url):
            let parallel: Bool
            if case .parallelDownload = source { parallel = true } else { parallel = false }
            try await ParallelISOTransfer.download(url, to: staging, preferParallel: parallel,
                progress: progress, configuration: configuration, chunkSize: rangeChunkSize)
            actual = try hashFile(staging, copyTo: nil, progress: progress)
        case .file(let url):
            guard url.isFileURL, url.pathExtension.lowercased() == "iso" else {
                throw MediaError("Choose a file with an .iso extension.")
            }
            #if !os(Linux)
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            #endif
            actual = try hashFile(url, copyTo: staging, progress: progress)
        }
        try Task.checkCancellation()
        guard actual == digest else {
            try files.removeItem(at: staging)
            if !importing { try? files.removeItem(at: manifest(digest)) }
            throw MediaError("SHA-256 mismatch. Check the release and language. The staged copy was discarded.")
        }
        // Both paths are in the same private directory. Replace in one rename.
        guard rename(staging.path, destination.path) == 0 else {
            throw MediaError("Could not save the verified ISO.")
        }
        if importing { try? files.removeItem(at: partial(digest)) }
        try? files.removeItem(at: manifest(digest))
    }

    private func hashFile(_ url: URL, copyTo target: URL?, progress: MediaProgress) throws -> String {
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        let output = try target.map { try FileHandle(forWritingTo: $0) }
        defer { try? output?.close() }
        let size = try input.seekToEnd()
        guard size > 0 && size <= MediaPolicy.limit else {
            throw MediaError("The file is empty or larger than 16 GiB.")
        }
        try input.seek(toOffset: 0)
        var hash = SHA256()
        var count: Int64 = 0
        while count < size {
            try Task.checkCancellation()
            guard let chunk = try input.read(upToCount: 1 << 20), !chunk.isEmpty else {
                throw MediaError("File ended early.")
            }
            try output?.write(contentsOf: chunk)
            hash.update(data: chunk)
            count += Int64(chunk.count)
            if count % (8 << 20) == 0 || count == size {
                progress(target == nil ? "Verifying" : "Copying and verifying", count, Int64(size))
            }
        }
        guard count == size, try input.seekToEnd() == size else { throw MediaError("File size changed.") }
        try output?.synchronize()
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
#endif

#if os(iOS)
@MainActor
struct MediaSetup: View {
    @State private var hash = ""
    @State private var link = ""
    @State private var parallelDownload = false
    @State private var picking = false
    @State private var confirmDiscard = false
    @State private var confirmClear = false
    @State private var discardHash: String?
    @FocusState private var focusedField: Field?
    private enum Field: Hashable { case hash, link }
    @State private var maintenance = false
    @State private var savedBytes: Int64?
    @State private var status = ""
    @State private var fraction = 0.0
    @State private var transfer: Task<Void, Never>?
    @State private var operation = UUID()
    @State private var inspecting = false
    @State private var inspection: String?

    private var busy: Bool { inspecting || transfer != nil || maintenance }

    private var direct: URL? { URL(string: link.trimmingCharacters(in: .whitespacesAndNewlines)) }
    private var ready: Bool { !busy && MediaPolicy.digest(hash) != nil }

    var body: some View {
        Form {
            Section("Windows 11 for Arm") {
                Link("Get the ISO and SHA-256 from Microsoft",
                     destination: URL(string: "https://www.microsoft.com/en-us/software-download/windows11arm64")!)
                Text("Choose your language. Copy its SHA-256 from “Verify your download” and paste it below.")
                TextField("64 hexadecimal digits", text: $hash, axis: .vertical)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(busy)
                    .focused($focusedField, equals: .hash)
                    .accessibilityLabel("Microsoft SHA-256")
                    .accessibilityIdentifier("media.hash")
                if !hash.isEmpty && MediaPolicy.digest(hash) == nil {
                    Text("SHA-256 must contain exactly 64 hexadecimal digits.")
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("media.hash.invalid")
                }
            }

            Section {
                TextField("Direct Microsoft ISO link", text: $link)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .disabled(busy)
                    .focused($focusedField, equals: .link)
                    .accessibilityIdentifier("media.link")
                if !link.isEmpty && !MediaPolicy.allowed(direct) {
                    Text("Paste the direct HTTPS download link or use Files.")
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("media.link.invalid")
                }
                Toggle("Parallel download", isOn: $parallelDownload)
                    .disabled(busy)
                    .accessibilityIdentifier("media.parallel")
                Text("Uses up to four connections only when supported by Microsoft. Existing sequential downloads continue normally. Turning this off keeps the completed contiguous portion; an unsupported server may require restarting the partial download.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button("Download or resume") {
                    if let direct {
                        begin(parallelDownload ? .parallelDownload(direct) : .download(direct))
                    }
                }
                .disabled(!ready || !MediaPolicy.allowed(direct))
                .accessibilityIdentifier("media.download")
                Button("Import ISO from Files") {
                    focusedField = nil
                    picking = true
                }
                .disabled(!ready)
                .accessibilityIdentifier("media.import")
                Button("Discard partial download", role: .destructive) {
                    guard !busy, let snapshot = MediaPolicy.digest(hash) else { return }
                    focusedField = nil
                    discardHash = snapshot
                    confirmDiscard = true
                }
                .disabled(!ready)
                .accessibilityIdentifier("media.discard")
                .alert("Remove the unfinished download for this SHA-256?", isPresented: $confirmDiscard) {
                    Button("Discard", role: .destructive) {
                        guard let snapshot = discardHash else { return }
                        discardHash = nil
                        discardPartial(snapshot)
                    }
                    .accessibilityIdentifier("media.discard.confirm")
                    Button("Cancel", role: .cancel) { discardHash = nil }
                        .accessibilityIdentifier("media.discard.cancel")
                }
            } footer: {
                Text("Keep this screen open. To resume later, paste a fresh link and the same hash. A matching ISO replaces any previously saved image.")
            }

            Section("Media storage") {
                if let savedBytes {
                    LabeledContent("Saved ISO", value: ByteCountFormatter.string(fromByteCount: savedBytes, countStyle: .file))
                        .accessibilityIdentifier("media.saved")
                    Button("Inspect saved ISO") { inspectSavedImage() }
                        .disabled(busy)
                        .accessibilityIdentifier("media.inspect")
                    if inspecting {
                        ProgressView("Inspecting saved ISO…")
                            .accessibilityIdentifier("media.inspect.progress")
                    } else if let inspection {
                        Text(verbatim: inspection)
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .accessibilityIdentifier("media.report")
                    }
                }
                if transfer != nil {
                    ProgressView(value: fraction) { Text(status) }
                        .accessibilityIdentifier("media.transfer.progress")
                    Button("Stop transfer") { transfer?.cancel() }
                        .accessibilityIdentifier("media.stop")
                } else if maintenance {
                    ProgressView(status)
                        .accessibilityIdentifier("media.maintenance.progress")
                } else if !status.isEmpty {
                    Text(status)
                        .accessibilityIdentifier("media.status")
                }
                Button("Clear media storage", role: .destructive) {
                    focusedField = nil
                    confirmClear = true
                }
                .disabled(busy)
                .accessibilityIdentifier("media.clear")
                .alert("Remove the saved ISO and all partial transfers from iWin?", isPresented: $confirmClear) {
                    Button("Clear media storage", role: .destructive) { clearMedia() }
                        .accessibilityIdentifier("media.clear.confirm")
                    Button("Cancel", role: .cancel) {}
                        .accessibilityIdentifier("media.clear.cancel")
                }
                Text("iWin can inspect the image. Installing Windows and launching Explorer are unavailable.")
                    .foregroundStyle(.secondary)
            }
        }
        .accessibilityIdentifier("media.form")
        .navigationTitle("Windows media")
        .scrollDismissesKeyboard(.interactively)
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("Done") { focusedField = nil }
                    .accessibilityIdentifier("media.keyboard.done")
            }
        }
        .task {
            guard !busy else { return }
            let id = operation
            let size = await MediaStore.shared.savedSize()
            guard operation == id, !busy else { return }
            savedBytes = size
        }
        .onDisappear { transfer?.cancel() }
        .fileImporter(isPresented: $picking, allowedContentTypes: [UTType(filenameExtension: "iso") ?? .data]) { result in
            switch result {
            case .success(let url): begin(.file(url))
            case .failure(let error):
                let failure = error as NSError
                if failure.domain != NSCocoaErrorDomain || failure.code != CocoaError.Code.userCancelled.rawValue {
                    status = "Could not open the selected ISO."
                }
            }
        }
    }

    private func discardPartial(_ hashSnapshot: String) {
        guard !busy else { return }
        maintenance = true
        operation = UUID()
        status = "Discarding partial download…"
        Task {
            defer { maintenance = false }
            do {
                try await MediaStore.shared.discard(hashSnapshot)
                status = "No partial download remains for this SHA-256."
            } catch { status = error.localizedDescription }
        }
    }

    private func clearMedia() {
        guard !busy else { return }
        maintenance = true
        operation = UUID()
        status = "Clearing local media…"
        Task {
            defer { maintenance = false }
            do {
                try await MediaStore.shared.clear()
                inspection = nil
                status = "Cleared iWin media storage."
            } catch { status = error.localizedDescription }
            savedBytes = await MediaStore.shared.savedSize()
        }
    }

    private func inspectSavedImage() {
        guard !busy, savedBytes != nil else { return }
        inspecting = true
        operation = UUID()
        inspection = nil
        status = ""
        Task {
            defer { inspecting = false }
            do {
                inspection = try await MediaStore.shared.inspect()
            } catch {
                status = "Inspection failed. " + error.localizedDescription
                savedBytes = await MediaStore.shared.savedSize()
            }
        }
    }

    private func begin(_ source: MediaStore.Source) {
        guard !busy, let hashSnapshot = MediaPolicy.digest(hash) else { return }
        focusedField = nil
        let id = UUID()
        operation = id
        inspection = nil
        fraction = 0
        status = "Preparing…"
        transfer = Task {
            defer { transfer = nil }
            do {
                try await MediaStore.shared.stage(source, hash: hashSnapshot) { label, count, total in
                    Task { @MainActor in
                        guard operation == id && transfer != nil else { return }
                        status = label
                        fraction = Double(count) / Double(total)
                    }
                }
                savedBytes = await MediaStore.shared.savedSize()
                status = "SHA-256 matched. ISO saved on this iPad."
                link = ""
            } catch {
                if Task.isCancelled { status = "Stopped." }
                else if let error = error as? MediaError { status = error.localizedDescription }
                else { status = "Transfer failed. Check free space, the network or file access, then try again." }
            }
        }
    }
}
#endif

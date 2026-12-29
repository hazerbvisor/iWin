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

    /// Never append a 200 response to a partial file. A complete partial can
    /// get a 416 after interruption during hashing and must be rehashed.
    static func total(_ response: HTTPURLResponse, offset: Int64) throws -> Int64 {
        let invalid = MediaError("Unexpected server response. Get a fresh link or use Files.")
        guard allowed(response.url), (0...limit).contains(offset) else { throw invalid }
        let range = response.value(forHTTPHeaderField: "Content-Range")
        if response.statusCode == 416, offset > 0, range == "bytes */\(offset)" { return offset }
        guard (response.value(forHTTPHeaderField: "Content-Encoding") ?? "identity").lowercased() == "identity",
              let length = Int64(response.value(forHTTPHeaderField: "Content-Length") ?? ""),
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
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        let cancellation = CancelHandle()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                let delegate = ISOTransfer(output: output, offset: offset,
                                           progress: progress, completion: continuation)
                let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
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

#if canImport(CryptoKit) || (os(Linux) && MEDIA_TESTS)
actor MediaStore {
    #if os(iOS)
    static let shared = MediaStore(root: URL.applicationSupportDirectory.appending(path: "WinPadMedia"))
    #endif
    private let root: URL
    private let files = FileManager.default
    private let configuration: URLSessionConfiguration
    private var active = false

    init(root: URL, configuration: URLSessionConfiguration = .ephemeral) {
        self.root = root
        self.configuration = configuration
    }

    enum Source: Sendable {
        case download(URL)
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

    func discard(_ hash: String) throws {
        guard !active, let digest = MediaPolicy.digest(hash) else {
            throw MediaError("Wait for the current transfer to finish and check the SHA-256.")
        }
        let url = partial(digest)
        if files.fileExists(atPath: url.path) { try files.removeItem(at: url) }
    }

    /// Only remove files WinPad owns in this dedicated media directory.
    func clear() throws {
        guard !active else { throw MediaError("Stop the transfer before clearing storage.") }
        guard files.fileExists(atPath: root.path) else { return }
        for url in try files.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) {
            let partial = url.pathExtension == "partial" &&
                MediaPolicy.digest(url.deletingPathExtension().lastPathComponent) != nil
            if partial || url.lastPathComponent == destination.lastPathComponent ||
                url.lastPathComponent == "import.tmp" {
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
        case .download:
            staging = partial(digest)
            importing = false
        case .file:
            staging = root.appending(path: "import.tmp")
            importing = true
        }
        if importing || !files.fileExists(atPath: staging.path) {
            guard files.createFile(atPath: staging.path, contents: nil) else {
                throw MediaError("Unable to create staging file. Check free space.")
            }
        }
        defer { if importing { try? files.removeItem(at: staging) } }

        let actual: String
        switch source {
        case .download(let url):
            try await ISOTransfer.download(url, to: staging, progress: progress, configuration: configuration)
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
            throw MediaError("SHA-256 mismatch. Check the release and language. The staged copy was discarded.")
        }
        // Both paths are in the same private directory. Replace in one rename.
        guard rename(staging.path, destination.path) == 0 else {
            throw MediaError("Could not save the verified ISO.")
        }
        if importing { try? files.removeItem(at: partial(digest)) }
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
    @State private var picking = false
    @State private var confirmDiscard = false
    @State private var confirmClear = false
    @State private var savedBytes: Int64?
    @State private var status = ""
    @State private var fraction = 0.0
    @State private var transfer: Task<Void, Never>?
    @State private var operation = UUID()
    @State private var inspecting = false
    @State private var inspection: String?

    private var busy: Bool { inspecting || transfer != nil }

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
                    .accessibilityLabel("Microsoft SHA-256")
                if !hash.isEmpty && MediaPolicy.digest(hash) == nil {
                    Text("SHA-256 must contain exactly 64 hexadecimal digits.").foregroundStyle(.secondary)
                }
            }

            Section {
                TextField("Direct Microsoft ISO link", text: $link)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .disabled(busy)
                if !link.isEmpty && !MediaPolicy.allowed(direct) {
                    Text("Paste the direct HTTPS download link or use Files.").foregroundStyle(.secondary)
                }
                Button("Download or resume") {
                    if let direct { begin(.download(direct)) }
                }
                .disabled(!ready || !MediaPolicy.allowed(direct))
                Button("Import ISO from Files") { picking = true }.disabled(!ready)
                Button("Discard partial download", role: .destructive) { confirmDiscard = true }
                    .disabled(!ready)
            } footer: {
                Text("Keep this screen open. To resume later, paste a fresh link and the same hash. A matching ISO replaces any previously saved image.")
            }

            Section("Media storage") {
                if let savedBytes {
                    LabeledContent("Saved ISO", value: ByteCountFormatter.string(fromByteCount: savedBytes, countStyle: .file))
                    Button("Inspect saved ISO") { inspectSavedImage() }
                        .disabled(busy)
                        .accessibilityIdentifier("media.inspect")
                    if inspecting {
                        ProgressView("Inspecting saved ISO…")
                    } else if let inspection {
                        Text(verbatim: inspection)
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .accessibilityIdentifier("media.report")
                    }
                }
                if transfer != nil {
                    ProgressView(value: fraction) { Text(status) }
                    Button("Stop transfer") { transfer?.cancel() }
                } else if !status.isEmpty {
                    Text(status)
                }
                Button("Clear media storage", role: .destructive) { confirmClear = true }
                    .disabled(busy)
                    .confirmationDialog("Remove the saved ISO and all partial transfers from WinPad?",
                                        isPresented: $confirmClear) {
                        Button("Clear media storage", role: .destructive) {
                            Task {
                                do {
                                    try await MediaStore.shared.clear()
                                    inspection = nil
                                    status = "Cleared WinPad media storage."
                                } catch { status = error.localizedDescription }
                                savedBytes = await MediaStore.shared.savedSize()
                            }
                        }
                    }
                Text("WinPad can inspect the image. Installing Windows and launching Explorer are unavailable.")
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Windows media")
        .task { savedBytes = await MediaStore.shared.savedSize() }
        .onDisappear { transfer?.cancel() }
        .fileImporter(isPresented: $picking, allowedContentTypes: [UTType(filenameExtension: "iso") ?? .data]) { result in
            switch result {
            case .success(let url): begin(.file(url))
            case .failure: status = "Could not open the selected ISO."
            }
        }
        .confirmationDialog("Remove the unfinished download for this SHA-256?", isPresented: $confirmDiscard) {
            Button("Discard", role: .destructive) {
                Task {
                    do {
                        try await MediaStore.shared.discard(hash)
                        status = "No partial download remains for this SHA-256."
                    } catch { status = error.localizedDescription }
                }
            }
        }
    }

    private func inspectSavedImage() {
        guard !busy, savedBytes != nil else { return }
        inspecting = true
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
        guard ready else { return }
        let id = UUID()
        operation = id
        inspection = nil
        fraction = 0
        status = "Preparing…"
        transfer = Task {
            defer { transfer = nil }
            do {
                try await MediaStore.shared.stage(source, hash: hash) { label, count, total in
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

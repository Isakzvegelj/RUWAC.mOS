import AppKit
import CryptoKit
import ImageIO
import UniformTypeIdentifiers

struct DraftDestination: Sendable, Equatable {
    let machine: Machine
    let session: DesktopSession
    let window: String?
    let pane: String?

    init(_ route: PaneRoute, on machine: Machine) {
        self.machine = machine
        session = route.session
        window = route.window.id
        pane = route.pane.id
    }

    init(localSession id: String, socket: String? = nil) {
        machine = .local
        session = DesktopSession(sessionID: id, name: "", engine: nil, socket: socket, sizePolicy: nil)
        window = nil
        pane = nil
    }
}

enum DraftImageSource: Sendable {
    case file(URL)
    case clipboard(Data)
}

struct DraftImageResult: Sendable {
    let observed: Bool
}

struct DraftImageAttachment: Sendable {
    private static let byteLimit = 64 * 1024 * 1024
    let engine: LocalEngine

    func attach(_ source: DraftImageSource, to destination: DraftDestination,
                whileCurrent: @escaping @MainActor @Sendable () -> Bool) async throws -> DraftImageResult {
        func checkTarget() async throws {
            try Task.checkCancellation()
            guard await whileCurrent() else { throw CancellationError() }
        }
        try await checkTarget()
        let machine = destination.machine
        let socket = destination.session.socket
        if let socket { try DesktopClient.requireSocketPath(socket) }
        let client = machine.isLocal ? engine.client(socket: socket ?? engine.socket)
            : DesktopClient(command: SSHCommand(timeout: 75).authenticated(for: machine))
        try DesktopClient.requireID(destination.session.sessionID, kind: "session")
        let pane: String
        if let explicit = destination.pane {
            pane = explicit
        } else {
            let panes = try await client.panes(in: destination.session, on: machine).filter { !$0.pane.ended }
            guard panes.count == 1, let only = panes.first else {
                throw DesktopError.failed("Choose the exact pane from the Sessions view to attach an image.")
            }
            pane = only.pane.id
        }
        try DesktopClient.requireID(pane, kind: "pane")

        let schema: Schema = try await client.request("schema", params: [:], on: machine, socket: socket)
        guard schema.methods.contains("pane.attachImage") else {
            throw DesktopError.failed("This terminal engine needs image attachment support. Open the draft in a current RUWAC engine.")
        }
        let initial: Job = try await client.request("job.query", params: ["pane": pane], on: machine, socket: socket)
        guard let pid = initial.foreground?.pid, pid > 0, initial.selected, !initial.paneEnded,
              initial.pane == pane, initial.session == destination.session.sessionID,
              destination.window == nil || initial.window == destination.window else {
            throw DesktopError.failed("Select the live provider pane in its RUWAC session.")
        }
        let probe: Probe = try await client.request("agent.probe", params: ["pane": pane], on: machine, socket: socket)
        let supportedDraft = probe.processDetected && ["codex", "claude"].contains(probe.adapter)
        let nested = machine.isLocal && !probe.processDetected && initial.foreground?.command == "ruwac"
        guard probe.pane == pane, probe.foregroundPID == pid, probe.selected, supportedDraft || nested else {
            throw DesktopError.failed("The selected pane needs a foreground Codex or Claude Code draft.")
        }
        try await checkTarget()

        let folder = try engine.imageDirectory
        let staged = try await stage(source, in: folder)
        var retainLocal = false
        defer { if !retainLocal { try? FileManager.default.removeItem(atPath: staged.path) } }
        if nested {
            try await checkTarget()
            retainLocal = true
            return try await offerToNestedClient(staged.path, pane: pane, pid: pid, socket: socket ?? engine.socket,
                                                 whileCurrent: whileCurrent)
        }
        if machine.isLocal {
            let before = try await imageNumber(client, machine: machine, socket: socket, pane: pane)
            try await checkTarget()
            // Keep the file after the request starts. It may be needed even if the reply is lost.
            retainLocal = true
            let receipt: LocalReceipt
            do {
                receipt = try await client.request("pane.attachImage", params: [
                    "pane": pane, "path": staged.path, "foreground_pid": pid,
                ], on: machine, socket: socket)
            } catch let error as DesktopError {
                if case .refused = error { retainLocal = false }
                throw error
            }
            guard receipt.pane == pane, receipt.queued, !receipt.submitted,
                  receipt.foregroundPID == pid, receipt.adapter == probe.adapter else { throw DesktopError.invalidReply }
            let deadline = ContinuousClock.now + .seconds(3)
            while ContinuousClock.now < deadline {
                try await checkTarget()
                let current: Job = try await client.request("job.query", params: ["pane": pane], on: machine, socket: socket)
                guard current.selected, current.foreground?.pid == pid else { break }
                if try await imageNumber(client, machine: machine, socket: socket, pane: pane) > before {
                    return DraftImageResult(observed: true)
                }
                try await Task.sleep(for: .milliseconds(80))
            }
            return DraftImageResult(observed: false)
        }

        // Use the profile's existing verified SSH route and RUWAC's bounded image-receive wire format.
        let uploadDirectory = try await client.remoteImageDirectory(on: machine)
        try await checkTarget()
        let id = "image-transfer_" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let header = try JSONSerialization.data(withJSONObject: [
            "id": id, "pane": pane, "directory": uploadDirectory, "foreground_pid": pid,
            "sha256": staged.sha256, "bytes": staged.bytes, "width": staged.width, "height": staged.height,
        ])
        let bytes = try Data(contentsOf: URL(filePath: staged.path), options: .mappedIfSafe)
        guard bytes.count == staged.bytes, Self.digest(bytes) == staged.sha256 else { throw DesktopError.invalidReply }
        var length = UInt32(header.count).bigEndian
        var transfer = withUnsafeBytes(of: &length) { Data($0) }
        transfer.append(header)
        transfer.append(bytes)
        try await checkTarget()
        let remote = try client.remoteArguments(machine, socket: socket, command: ["image-receive"])
        let response = try await client.command.run(client.invocation(machine, remote: remote), input: transfer)
        let envelope = try JSONDecoder().decode(RemoteEnvelope.self, from: response)
        let result = envelope.result
        let remotePath = URL(filePath: result.path)
        guard envelope.version == 0, envelope.id == id, result.pane == pane, result.queued, !result.submitted,
              !result.consumed, result.adapter == probe.adapter, result.sha256 == staged.sha256,
              result.bytes == staged.bytes, result.width == staged.width, result.height == staged.height,
              result.fileMode == 0o600, result.directoryMode == 0o700,
              remotePath.deletingLastPathComponent().path == uploadDirectory,
              Machine.syntax(remotePath.lastPathComponent, #"\A[a-f0-9]{32}\.png\z"#) else { throw DesktopError.invalidReply }
        return DraftImageResult(observed: result.observed)
    }

    private func offerToNestedClient(_ path: String, pane: String, pid: Int, socket: String,
                                    whileCurrent: @escaping @MainActor @Sendable () -> Bool) async throws -> DraftImageResult {
        let command = engine.command(socket: socket, timeout: 14)
        let bytes = try await withThrowingTaskGroup(of: Data.self) { group in
            group.addTask { try await command.runWhileInputOpen(["image-offer", pane, String(pid), path]) }
            group.addTask {
                while await whileCurrent() { try await Task.sleep(for: .milliseconds(35)) }
                throw CancellationError()
            }
            defer { group.cancelAll() }
            guard let result = try await group.next() else { throw CancellationError() }
            return result
        }
        let receipt = try JSONDecoder().decode(NestedReceipt.self, from: bytes)
        guard receipt.pane == pane, receipt.queued, !receipt.submitted, receipt.localNestedHandoff else {
            throw DesktopError.invalidReply
        }
        return DraftImageResult(observed: false)
    }

    private func stage(_ source: DraftImageSource, in directory: URL) async throws -> Staged {
        let input: URL
        var generated: URL?
        defer { if let generated { try? FileManager.default.removeItem(at: generated) } }
        switch source {
        case .file(let url): input = url
        case .clipboard(let data):
            let png = try await Task.detached { try Self.png(from: data) }.value
            try Task.checkCancellation()
            let url = directory.appending(path: "clipboard-\(UUID().uuidString).png")
            try png.write(to: url, options: .withoutOverwriting)
            generated = url
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            input = url
        }
        let output = try await engine.client.command.run(["image-stage", input.path, directory.path], input: nil)
        let image = try JSONDecoder().decode(Staged.self, from: output)
        let url = URL(filePath: image.path)
        guard url.deletingLastPathComponent().path == directory.path, Self.validAbsolutePath(image.path),
              Machine.syntax(url.lastPathComponent, #"\A[a-f0-9]{32}\.png\z"#), (1...Self.byteLimit).contains(image.bytes),
              (1...4096).contains(image.width), (1...4096).contains(image.height),
              Machine.syntax(image.sha256, #"\A[a-f0-9]{64}\z"#) else { throw DesktopError.invalidReply }
        return image
    }

    private func imageNumber(_ client: DesktopClient, machine: Machine, socket: String?, pane: String) async throws -> Int {
        let capture: DesktopCapture = try await client.request("pane.capture", params: ["pane": pane, "lines": 100], on: machine, socket: socket)
        guard capture.pane == pane else { throw DesktopError.invalidReply }
        return Self.imageNumber(in: capture.text)
    }

    static func imageNumber(in screen: String) -> Int {
        let lines = screen.split(separator: "\n", omittingEmptySubsequences: false)
        func isPrompt(_ line: Substring) -> Bool {
            let content = line.drop(while: \.isWhitespace)
            return content.hasPrefix("›") || content.hasPrefix("❯")
        }
        guard let start = lines.lastIndex(where: isPrompt) else { return 0 }
        let composer = lines[start...].prefix { line in
            if isPrompt(line) { return true }
            let content = line.drop(while: \.isWhitespace)
            let mode = content.split(separator: " · ", maxSplits: 1).first ?? content
            let components = content.split(separator: " · ", maxSplits: 1)
            let model = components.first?.split(separator: " ").first
            let codexStatus = components.count == 2 && model?.wholeMatch(of: /gpt-[0-9][A-Za-z0-9._-]*/) != nil
            return !codexStatus && !content.hasPrefix("GPT-") && !line.contains("context left")
                && !line.contains("? for shortcuts") && !line.contains("shift+tab to cycle")
                && !((mode.hasPrefix("⏵⏵ ") || mode.hasPrefix("⏸ ")) && mode.hasSuffix(" on"))
        }
        return composer.flatMap { $0.matches(of: /\[Image #([0-9]+)\]/) }.compactMap { Int($0.1) }.max() ?? 0
    }

    private static func png(from data: Data) throws -> Data {
        guard (1...byteLimit).contains(data.count), let source = CGImageSourceCreateWithData(data as CFData, nil),
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = properties[kCGImagePropertyPixelWidth] as? Int, (1...4096).contains(width),
              let height = properties[kCGImagePropertyPixelHeight] as? Int, (1...4096).contains(height),
              let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
            throw DesktopError.failed("Choose a PNG or clipboard image up to 4096 pixels on each side.")
        }
        let data = NSMutableData()
        guard let output = CGImageDestinationCreateWithData(data, UTType.png.identifier as CFString, 1, nil) else {
            throw DesktopError.invalidReply
        }
        CGImageDestinationAddImage(output, image, nil)
        guard CGImageDestinationFinalize(output), data.length <= byteLimit else { throw DesktopError.outputLimit }
        return data as Data
    }

    private static func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

    private static func validAbsolutePath(_ path: String) -> Bool {
        path.hasPrefix("/") && Machine.singleLine(path, limit: 512)
    }

    private struct Schema: Decodable { let methods: [String] }
    private struct Job: Decodable {
        struct Foreground: Decodable { let pid: Int; let command: String? }
        let pane: String, window: String, session: String
        let selected: Bool, paneEnded: Bool
        let foreground: Foreground?
        enum CodingKeys: String, CodingKey { case pane, window, session, selected, foreground; case paneEnded = "pane_ended" }
    }
    private struct NestedReceipt: Decodable {
        let pane: String, queued: Bool, submitted: Bool, localNestedHandoff: Bool
        enum CodingKeys: String, CodingKey {
            case pane, queued, submitted
            case localNestedHandoff = "local_nested_handoff"
        }
    }
    private struct Probe: Decodable {
        let pane: String, adapter: String
        let foregroundPID: Int?, selected: Bool, processDetected: Bool
        enum CodingKeys: String, CodingKey {
            case pane, adapter, selected
            case foregroundPID = "foreground_pid", processDetected = "process_detected"
        }
    }
    private struct Staged: Decodable { let path: String, sha256: String; let bytes: Int, width: Int, height: Int }
    private struct LocalReceipt: Decodable {
        let pane: String, adapter: String
        let queued: Bool, submitted: Bool, foregroundPID: Int
        enum CodingKeys: String, CodingKey { case pane, adapter, queued, submitted; case foregroundPID = "foreground_pid" }
    }
    private struct RemoteEnvelope: Decodable {
        struct Receipt: Decodable {
            let pane: String, path: String, adapter: String, sha256: String
            let queued: Bool, submitted: Bool, consumed: Bool, observed: Bool
            let bytes: Int, width: Int, height: Int, fileMode: Int, directoryMode: Int
            enum CodingKeys: String, CodingKey {
                case pane, path, adapter, sha256, queued, submitted, consumed, bytes, width, height
                case observed = "draft_attachment_observed", fileMode = "file_mode", directoryMode = "directory_mode"
            }
        }
        let version: Int, id: String, result: Receipt
    }
}

private extension DesktopClient {
    func remoteImageDirectory(on machine: Machine) async throws -> String {
        let arguments = try invocation(machine, remote: ["mktemp", "-d", "/tmp/ruwac-image.XXXXXXXXXX"])
        let response = try await command.run(arguments, input: nil)
        guard let text = String(data: response, encoding: .utf8), text.hasSuffix("\n") else { throw DesktopError.invalidReply }
        let path = String(text.dropLast())
        guard Machine.syntax(path, #"\A/tmp/ruwac-image\.[A-Za-z0-9]{10}\z"#) else { throw DesktopError.invalidReply }
        return path
    }
}

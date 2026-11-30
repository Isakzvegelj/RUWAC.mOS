import AppKit
import Darwin
import Foundation
import SwiftUI

struct FileTransferJob: Decodable, Identifiable {
    enum Kind: String, Decodable { case sftp, rsync }
    let id: String
    let kind: Kind
    let upload: Bool
    let local: String?
    let remote: String?
    let destination: String?
    let phase: String
    let eligible: Bool

    var displayPath: String { destination ?? (upload ? remote : local) ?? "" }
}

struct FileTransferCopy: Identifiable {
    enum Method: Equatable { case sftp, rsync }
    let id = UUID()
    let method: Method
    let local: URL
    let remote: String
    let upload: Bool
    var overwrite = false

    var title: String { method == .sftp ? "SFTP Transfer" : "Staged Rsync Copy" }
    var destination: String { upload ? remote : local.path }
}

@MainActor @Observable
final class FileTransfers {
    enum Action {
        case copy(FileTransferCopy), resume(String), discard(String), recover(String), list, directory(String)

        var name: String {
            switch self {
            case .copy(let request): request.method == .sftp ? "start" : "rsync"
            case .resume: "resume"
            case .discard: "discard"
            case .recover: "recover"
            case .list: "list"
            case .directory: "directory"
            }
        }

        func encode(into payload: inout [String: Any]) {
            switch self {
            case .copy(let request):
                payload["local"] = request.local.path
                payload["remote"] = request.remote
                payload["upload"] = request.upload
                payload["overwrite"] = request.overwrite
            case .resume(let id), .discard(let id), .recover(let id): payload["id"] = id
            case .directory(let path): payload["path"] = path
            case .list: break
            }
        }

        var needsPassword: Bool {
            switch self {
            case .list, .recover: false
            case .copy(let request): request.method == .sftp
            default: true
            }
        }

        var completedJob: String? {
            switch self {
            case .resume(let id), .discard(let id), .recover(let id): id
            default: nil
            }
        }
    }

    private struct Response: Decodable {
        let kind: String
        let bytes: UInt64?
        let message: String?
        let result: Result?

        struct Result: Decodable {
            let jobs: [FileTransferJob]?
            let message: String?
            let directory: RemoteDirectory?
            let receipt: Receipt?
        }

        struct Receipt: Decodable {
            let localDestination: String?

            enum CodingKeys: String, CodingKey { case localDestination = "local_destination" }
        }
    }

    private(set) var busy = false
    private(set) var pausing = false
    private(set) var bytes: UInt64 = 0
    private(set) var jobs: [FileTransferJob] = []
    private(set) var completedDownload: URL?
    var message: String?
    var issue: String?
    private var pipe: FileHandle?

    static func listDirectory(_ path: String, on machine: Machine) async throws -> RemoteDirectory {
        let reader = FileTransfers()
        let response = try await reader.run(.directory(path), on: machine)
        guard let result = response.directory else { throw DesktopError.invalidReply }
        return result
    }

    func start(_ action: Action, on machine: Machine, onCompletion: (@MainActor () -> Void)? = nil) {
        guard !busy else { return }
        message = nil
        completedDownload = nil
        issue = nil
        bytes = 0
        pausing = false
        busy = true
        Task {
            defer { busy = false; pausing = false }
            do {
                let result = try await run(action, on: machine)
                if let resultJobs = result.jobs { jobs = resultJobs }
                if let id = action.completedJob { jobs.removeAll { $0.id == id } }
                if let destination = result.receipt?.localDestination, destination.hasPrefix("/") {
                    completedDownload = URL(filePath: destination)
                }
                message = result.message
                onCompletion?()
            } catch {
                if pausing { message = error.localizedDescription }
                else { issue = error.localizedDescription }
            }
        }
    }

    func revealCompletedDownload(select: ([URL]) -> Void = NSWorkspace.shared.activateFileViewerSelecting) {
        guard let download = completedDownload, !busy else { return }
        guard Self.isCurrentLocalDownload(download.path) else {
            completedDownload = nil
            issue = "The downloaded item is no longer available at that location."
            return
        }
        select([download])
    }

    private static func isCurrentLocalDownload(_ path: String) -> Bool {
        var item = stat()
        guard lstat(path, &item) == 0 else { return false }
        let kind = item.st_mode & S_IFMT
        guard kind == S_IFREG || kind == S_IFDIR, let canonical = realpath(path, nil) else { return false }
        defer { free(canonical) }
        return String(cString: canonical) == path
    }

    func pause() {
        guard busy, !pausing else { return }
        pausing = true
        try? pipe?.close()
        pipe = nil
    }

    private func run(_ action: Action, on machine: Machine) async throws -> Response.Result {
        if pausing { throw DesktopError.failed("Transfer paused.") }
        let worker = Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac-macos-files")
        guard FileManager.default.isExecutableFile(atPath: worker.path) else {
            throw DesktopError.failed("This build is missing the RUWAC Files helper.")
        }
        let payload = try encode(action, on: machine)
        let process = Process()
        let stdin = Pipe()
        let stdout = Pipe()
        process.executableURL = worker
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = FileHandle.nullDevice
        let input = stdin.fileHandleForWriting
        pipe = input
        defer {
            if pipe != nil { try? input.close() }
            pipe = nil
        }
        try process.run()
        do { try input.write(contentsOf: payload) }
        catch { throw DesktopError.failed("Could not send the transfer request.") }
        let decoder = JSONDecoder()
        for try await line in stdout.fileHandleForReading.bytes.lines {
            guard line.utf8.count <= 2_097_152,
                  let response = try? decoder.decode(Response.self, from: Data(line.utf8)) else {
                throw DesktopError.invalidReply
            }
            switch response.kind {
            case "progress": bytes = response.bytes ?? bytes
            case "complete":
                guard let result = response.result else { throw DesktopError.invalidReply }
                return result
            case "error": throw DesktopError.failed(response.message ?? "File transfer failed.")
            default: throw DesktopError.invalidReply
            }
        }
        throw DesktopError.failed("The transfer worker exited. Check Pending Transfers for a retained job.")
    }

    private func encode(_ action: Action, on machine: Machine) throws -> Data {
        if let issue = machine.groupCredentials?.sshIssue { throw DesktopError.failed(issue) }
        let ssh = machine.profile.ssh
        let storedPassword = ssh.savedPassword == true
        if case .copy(let request) = action, request.method == .rsync, storedPassword {
            throw DesktopError.failed("Rsync uses an SSH key or agent. Use SFTP for a saved server password.")
        }
        var profile: [String: Any] = [
            "id": machine.id.uuidString.lowercased(),
            "server": machine.host, "username": machine.user,
            "secret_reference": storedPassword ? "server-keychain" : "",
            "preferences": [
                "identity_file": NSString(string: ssh.identityFile).expandingTildeInPath,
                "known_hosts": NSString(string: ssh.knownHostsFile).expandingTildeInPath,
                "ssh_jump_alias": ssh.jumpHost,
            ],
        ]
        if let port = machine.port { profile["port"] = port }
        if storedPassword && action.needsPassword { profile["password"] = try SSHCredentials.password(for: machine) }
        var payload: [String: Any] = ["profile": profile, "action": action.name]
        action.encode(into: &payload)
        var data = try JSONSerialization.data(withJSONObject: payload)
        data.append(10)
        return data
    }
}

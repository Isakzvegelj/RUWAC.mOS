import CryptoKit
import Foundation

struct RemoteFile: Decodable, Identifiable, Sendable {
    let name: String
    let directory: Bool
    let link: Bool
    let size: Int?

    var id: String { name }
}

struct RemoteDirectory: Decodable, Sendable {
    let path: String
    let parent: String
    let entries: [RemoteFile]
    let truncated: Bool

    func appending(_ name: String) -> String { (path == "/" ? "" : path) + "/" + name }
}

struct RemoteFiles: Sendable {
    let machine: Machine

    func readText(_ path: String) async throws -> (text: String, digest: String) {
        let data = try await run(Self.downloadScript, path: path,
                                 via: SSHCommand(outputLimit: 1_048_576, timeout: 25))
        guard let text = String(data: data, encoding: .utf8), !text.utf8.contains(0) else {
            throw DesktopError.failed("The remote file is not UTF-8 text.")
        }
        return (text, SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
    }

    func save(_ text: String, to path: String, expected: String) async throws {
        let data = Data(text.utf8)
        guard data.count <= 1_048_576, !data.contains(0) else {
            throw DesktopError.failed("Editing supports UTF-8 text up to 1 MiB.")
        }
        try await write(["action": "edit", "path": path, "expected": expected, "size": data.count], data: data)
    }

    func createDirectory(_ path: String) async throws {
        try await write(["action": "mkdir", "path": path])
    }

    func rename(_ path: String, to name: String) async throws {
        try await write(["action": "rename", "path": path, "name": name])
    }

    func remove(_ path: String) async throws {
        try await write(["action": "remove", "path": path])
    }

    private func write(_ request: [String: Any], data: Data = Data()) async throws {
        guard !machine.isExample, let target = request["path"] as? String,
              !target.isEmpty, target.utf8.count <= 4_096, !target.utf8.contains(0),
              let script = Bundle.main.url(forResource: "RemoteFileWrite", withExtension: "py", subdirectory: "Resources") else {
            throw DesktopError.invalidTarget
        }
        let source = try String(contentsOf: script, encoding: .utf8)
        let command = TerminalLaunch.shell(["python3", "-I", "-c", source])
        var input = try JSONSerialization.data(withJSONObject: request)
        input.append(10)
        input.append(data)
        _ = try await SSHCommand(outputLimit: 65_536, timeout: 75).authenticated(for: machine).run(
            try machine.sshArguments() + [command], input: input)
    }

    private func run(_ script: String, path: String, via runner: SSHCommand) async throws -> Data {
        guard !machine.isExample, path.utf8.count <= 4_096, !path.utf8.contains(0) else {
            throw DesktopError.invalidTarget
        }
        let command = ["python3", "-I", "-c", script].map(DesktopClient.quote).joined(separator: " ")
        return try await runner.authenticated(for: machine).run(try machine.sshArguments() + [command], input: JSONEncoder().encode(path))
    }

    private static let downloadScript = """
    import json, os, stat, sys
    path = os.path.abspath(os.path.expanduser(json.load(sys.stdin)))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        details = os.fstat(stream.fileno())
        if not stat.S_ISREG(details.st_mode) or details.st_size > 33554432:
            raise SystemExit('Download requires a regular file no larger than 32 MiB.')
        remaining = 33554433
        while remaining:
            block = stream.read(min(remaining, 65536))
            if not block:
                break
            sys.stdout.buffer.write(block)
            remaining -= len(block)
    """
}

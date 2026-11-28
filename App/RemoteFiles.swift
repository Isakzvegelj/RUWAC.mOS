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

    func list(_ path: String) async throws -> RemoteDirectory {
        let data = try await run(Self.listScript, path: path, via: SSHCommand())
        do { return try JSONDecoder().decode(RemoteDirectory.self, from: data) }
        catch { throw DesktopError.invalidReply }
    }

    func download(_ path: String) async throws -> Data {
        try await run(Self.downloadScript, path: path, via: SSHCommand(outputLimit: 32 * 1_048_576, timeout: 75))
    }

    private func run(_ script: String, path: String, via runner: SSHCommand) async throws -> Data {
        guard !machine.isExample, path.utf8.count <= 4_096, !path.utf8.contains(0) else {
            throw DesktopError.invalidTarget
        }
        let command = ["python3", "-I", "-c", script].map(DesktopClient.quote).joined(separator: " ")
        return try await runner.run(try machine.sshArguments() + [command], input: JSONEncoder().encode(path))
    }

    private static let listScript = """
    import itertools, json, os, stat, sys
    path = os.path.abspath(os.path.expanduser(json.load(sys.stdin)))
    rows = []
    with os.scandir(path) as entries:
        for entry in itertools.islice(entries, 1001):
            details = entry.stat(follow_symlinks=False)
            rows.append(dict(name=entry.name, directory=stat.S_ISDIR(details.st_mode),
                             link=stat.S_ISLNK(details.st_mode), size=details.st_size if stat.S_ISREG(details.st_mode) else None))
    truncated = len(rows) > 1000
    rows = sorted(rows[:1000], key=lambda row: (not row['directory'], row['name'].casefold()))
    print(json.dumps(dict(path=path, parent=os.path.dirname(path), entries=rows, truncated=truncated), ensure_ascii=True))
    """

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

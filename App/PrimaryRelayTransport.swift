import Darwin
import Foundation

enum PrimaryRelayCommand {
    static func launch(for machine: Machine, settings: RDPPreferences) throws -> TerminalLaunch {
        guard let route = settings.selectionRoute else { throw DesktopError.invalidTarget }
        try route.validate()
        var ssh = machine
        var details = machine.profile
        details.connection = .ssh
        details.ssh.savedPassword = false
        ssh.details = details
        ssh.host = settings.host
        ssh.user = route.username
        ssh.port = route.port
        let initial = try ssh.sshArguments()
        guard let boundary = initial.firstIndex(of: "--") else { throw DesktopError.invalidTarget }
        let keepalive = ["-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=2"]

        guard let resources = Bundle.main.resourceURL?.appending(path: "Resources/Primary") else {
            throw DesktopError.failed("Selection relay resources are missing.")
        }
        let files = [("compositor_identity", "compositor_identity"), ("native_publisher", "native_publisher"),
                     ("framed_publisher", "framed_publisher"), ("legacy_primary", "primary-selection"),
                     ("primary_native_peer", "primary_native_peer"), ("primary_entry", "primary_entry")]
        let modules = try Dictionary(uniqueKeysWithValues: files.map { name, file in
            let source = try String(contentsOf: resources.appending(path: file + ".py"), encoding: .utf8)
            return (name, source)
        })
        let encoded = try JSONSerialization.data(withJSONObject: modules, options: .sortedKeys).base64EncodedString()
        let script = """
        import sys,types,json,base64
        sources=json.loads(base64.b64decode('\(encoded)'))
        for name in ('compositor_identity','native_publisher','framed_publisher','legacy_primary','primary_native_peer','primary_entry'):
         module=types.ModuleType(name);sys.modules[name]=module
         exec(compile(sources[name],'<ruwac-primary/'+name+'>','exec'),module.__dict__)
        raise SystemExit(sys.modules['primary_entry'].main())
        """
        let allowedLabel = String(decoding: Array(("RUWAC · " + machine.name).utf8.prefix(156)), as: UTF8.self)
        let remote = TerminalLaunch.shell(["python3", "-c", script, "--desktop", route.display, "--label", allowedLabel])
        guard remote.utf8.count <= 120 * 1024 else { throw DesktopError.outputLimit }
        let arguments = Array(initial[..<boundary]) + keepalive + Array(initial[boundary...]) + [remote]
        return TerminalLaunch(arguments: arguments)
    }
}

@MainActor
final class PrimaryRelayTransport {
    nonisolated private static let frameLimit = 6 * 1024 * 1024 + 1024
    private let process = Process()
    private let input: BoundedPipeWriter
    private var reader: Task<Void, Never>?

    init(_ launch: TerminalLaunch, receive: @escaping @MainActor @Sendable (Data) -> Void,
         ended: @escaping @MainActor @Sendable () -> Void) throws {
        let outgoing = Pipe()
        let incoming = Pipe()
        input = BoundedPipeWriter(handle: outgoing.fileHandleForWriting)
        process.executableURL = URL(filePath: launch.executable)
        process.arguments = launch.arguments
        process.standardInput = outgoing
        process.standardOutput = incoming
        process.standardError = FileHandle.nullDevice
        try process.run()
        let handle = incoming.fileHandleForReading
        reader = Task.detached(priority: .utility) {
            defer { try? handle.close() }
            var partial = Data()
            var buffer = [UInt8](repeating: 0, count: 32 * 1024)
            do {
                while !Task.isCancelled {
                    let count = buffer.withUnsafeMutableBytes { bytes in
                        Darwin.read(handle.fileDescriptor, bytes.baseAddress, bytes.count)
                    }
                    if count < 0 && errno == EINTR { continue }
                    guard count > 0 else { break }
                    let chunk = Data(buffer.prefix(count))
                    var tail = chunk[...]
                    while let newline = tail.firstIndex(of: 10) {
                        let line = tail[..<newline]
                        guard partial.count + line.count <= Self.frameLimit else { throw DesktopError.outputLimit }
                        partial.append(contentsOf: line)
                        await receive(partial)
                        partial.removeAll(keepingCapacity: false)
                        tail = tail[tail.index(after: newline)...]
                    }
                    guard partial.count + tail.count <= Self.frameLimit else { throw DesktopError.outputLimit }
                    partial.append(contentsOf: tail)
                }
            } catch {}
            if !Task.isCancelled { await ended() }
        }
    }

    func send(_ fields: [String: Any]) -> Bool {
        guard var data = try? JSONSerialization.data(withJSONObject: fields), data.count <= Self.frameLimit else { return false }
        data.append(10)
        return input.send(data)
    }

    func close() {
        reader?.cancel()
        reader = nil
        input.close()
        if process.isRunning {
            process.terminate()
            Task { [process] in
                try? await Task.sleep(for: .seconds(1))
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            }
        }
    }
}

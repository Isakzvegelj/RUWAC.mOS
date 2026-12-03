import Darwin
import Foundation
import SwiftUI

struct LocalEngine: Sendable {
    let binary: String
    let runtime: URL
    let stateFile: URL?
    private let pinnedSocket: String?

    init(binary: String, runtime: URL, stateFile: URL?, pinnedSocket: String? = nil) {
        self.binary = binary
        self.runtime = runtime
        self.stateFile = stateFile
        self.pinnedSocket = pinnedSocket
    }

    static func open() throws -> LocalEngine {
        let files = FileManager.default
        let executable = Bundle.main.bundleURL.appending(path: "Contents/Helpers/ruwac")
        guard files.isExecutableFile(atPath: executable.path) else {
            throw DesktopError.failed("This build is missing the RUWAC terminal engine.")
        }
        if DesktopLaunch.isScoped {
            guard let launch = DesktopLaunch.current else {
                throw DesktopError.failed("The command-line workspace request is invalid.")
            }
            let endpoint = URL(filePath: launch.socket).standardizedFileURL
            let runtime = endpoint.deletingLastPathComponent()
            var socketInfo = stat()
            var directoryInfo = stat()
            guard lstat(runtime.path, &directoryInfo) == 0, directoryInfo.st_mode & S_IFMT == S_IFDIR,
                  directoryInfo.st_uid == geteuid(), directoryInfo.st_mode & 0o777 == 0o700,
                  lstat(endpoint.path, &socketInfo) == 0, socketInfo.st_mode & S_IFMT == S_IFSOCK,
                  socketInfo.st_uid == geteuid(), socketInfo.st_mode & 0o777 == 0o600 else {
                throw DesktopError.failed("The selected private terminal engine is unavailable.")
            }
            return LocalEngine(binary: executable.path, runtime: runtime, stateFile: nil, pinnedSocket: endpoint.path)
        }
        let runtime = URL(filePath: "/tmp/ruwac-macos-\(geteuid())")
        let support = URL.applicationSupportDirectory.appending(path: "RUWAC/Engine")
        try privateDirectory(runtime)
        try privateDirectory(support)
        return LocalEngine(binary: executable.path, runtime: runtime, stateFile: support.appending(path: "history.json"))
    }

    var socket: String { pinnedSocket ?? runtime.appending(path: "control.sock").path }

    var client: DesktopClient { client(socket: socket) }

    func client(socket: String) -> DesktopClient {
        DesktopClient(command: command(socket: socket), listSiblingEngines: pinnedSocket == nil) { command(socket: $0) }
    }

    func command(socket: String, timeout: TimeInterval = 25) -> SSHCommand {
        SSHCommand(
            executable: "/usr/bin/env", fixedArguments: environment + [binary, "--socket", socket],
            timeout: timeout
        )
    }

    func launch(_ arguments: [String], socket alternate: String? = nil, sizingControl: Bool = false,
                keepEnded: Bool = false) -> TerminalLaunch {
        var settings = environment
        if arguments.first == "attach" { settings += ["RUWAC_DESKTOP_LINKS=1", "RUWAC_DESKTOP_COPY=1"] }
        if sizingControl { settings.append("RUWAC_DESKTOP_SIZING=1") }
        if keepEnded { settings.append("RUWAC_DESKTOP_KEEP_ENDED=1") }
        return TerminalLaunch(executable: "/usr/bin/env", arguments: settings + [binary, "--socket", alternate ?? socket] + arguments)
    }

    static func isEngineEndpoint(_ name: String) -> Bool {
        Machine.syntax(name, #"\Aengine-[0-9]+\.[0-9]+\.[0-9]+(?:m[1-9][0-9]{0,9})?\.sock\z"#)
    }

    func socket(for endpoint: String?) throws -> String {
        guard let endpoint else { return socket }
        guard Self.isEngineEndpoint(endpoint) else { throw DesktopError.invalidTarget }
        return runtime.appending(path: endpoint).path
    }

    func createSession(named name: String, arguments: [String]? = nil,
                       sizePolicy: TerminalSizingPolicy = .legacy) async throws -> (session: String, socket: String, terminal: LiveTerminalIdentity?) {
        try DesktopClient.requireSessionName(name)
        if let pinnedSocket {
            let created = try await client.createSessionDetails(named: name, on: .local, arguments: arguments,
                                                                sizePolicy: sizePolicy, socket: pinnedSocket)
            return (created.session, pinnedSocket, created.initialTerminal)
        }
        guard let stateFile else { throw DesktopError.invalidTarget }
        let routing = try await command(socket: socket).run(["engine", "route", "--history", stateFile.path, "--json"], input: nil)
        guard let reply = try? JSONDecoder().decode(RouteReply.self, from: routing), reply.version == 0,
              reply.result.socket.hasPrefix("/") else {
            throw DesktopError.invalidReply
        }
        let selected = URL(filePath: reply.result.socket)
        let nameOnDisk = selected.lastPathComponent
        guard selected.deletingLastPathComponent().standardizedFileURL.path == runtime.standardizedFileURL.path,
              nameOnDisk == "control.sock" || Self.isEngineEndpoint(nameOnDisk) else {
            throw DesktopError.invalidReply
        }
        let selectedSocket = try socket(for: nameOnDisk == "control.sock" ? nil : nameOnDisk)
        let created = try await client.createSessionDetails(named: name, on: .local, arguments: arguments,
                                                            sizePolicy: sizePolicy, socket: selectedSocket)
        return (created.session, selectedSocket, created.initialTerminal)
    }

    struct UpdatedWorkspace: Decodable {
        let socket: String
        let guiPID: Int32?

        enum CodingKeys: String, CodingKey { case socket; case guiPID = "gui_pid" }
    }

    func prepareUpdatedWorkspace() async throws -> UpdatedWorkspace {
        guard pinnedSocket == nil, let stateFile else { throw DesktopError.invalidTarget }
        let data = try await command(socket: socket).run(
            ["engine", "prepare-workspace", "--history", stateFile.path, "--json"], input: nil
        )
        struct Reply: Decodable { let version: Int; let result: UpdatedWorkspace }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: data), reply.version == 0 else {
            throw DesktopError.invalidReply
        }
        let destination = reply.result
        try DesktopClient.requireSocketPath(destination.socket)
        let endpoint = URL(filePath: destination.socket).lastPathComponent
        guard destination.socket == (try? socket(for: endpoint)),
              destination.guiPID.map({ $0 > 0 }) ?? true else { throw DesktopError.invalidReply }
        return destination
    }

    struct SessionCatalog: Decodable {
        let sessions: [DesktopSession]
        let unavailable: Int
    }

    func sessionCatalog() async throws -> SessionCatalog {
        guard pinnedSocket == nil, let stateFile else {
            return SessionCatalog(sessions: try await client.sessions(on: .local), unavailable: 0)
        }
        let data = try await command(socket: socket).run(["engine", "sessions", "--history", stateFile.path, "--json"], input: nil)
        struct Reply: Decodable { let version: Int; let result: SessionCatalog }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: data), reply.version == 0,
              reply.result.unavailable >= 0,
              Set(reply.result.sessions.map(\.id)).count == reply.result.sessions.count else {
            throw DesktopError.invalidReply
        }
        for row in reply.result.sessions {
            try DesktopClient.requireID(row.sessionID, kind: "session")
            guard let endpoint = row.socket else { throw DesktopError.invalidReply }
            try DesktopClient.requireSocketPath(endpoint)
            let name = URL(filePath: endpoint).lastPathComponent
            guard endpoint == (try? socket(for: name == "control.sock" ? nil : name)) else {
                throw DesktopError.invalidReply
            }
        }
        return reply.result
    }

    func reopen(_ session: String, socket: String) async throws {
        try DesktopClient.requireID(session, kind: "session")
        guard let stateFile else {
            // A scoped CLI window has no authority over arbitrary checkpoint paths.
            let saved = DesktopSession(sessionID: session, name: "", engine: nil, socket: socket, sizePolicy: nil)
            let panes = try await client.panes(in: saved, on: .local)
            guard !panes.isEmpty else { throw DesktopError.invalidTarget }
            return
        }
        let data = try await command(socket: socket).run([
            "engine", "reopen", "--history", stateFile.path, "--session", session, "--json",
        ], input: nil)
        guard let reply = try? JSONDecoder().decode(ReopenReply.self, from: data), reply.version == 0,
              reply.result.session == session, reply.result.socket == socket else {
            throw DesktopError.invalidReply
        }
    }

    private struct ReopenReply: Decodable {
        struct Attachment: Decodable { let socket: String; let session: String }
        let version: Int
        let result: Attachment
    }

    struct CreatedTerminal {
        let session: String
        let socket: String
        let launch: TerminalLaunch
        var terminal: LiveTerminalIdentity? = nil
    }

    func create(name: String, command: TerminalLaunch, keepEnded: Bool = false) async throws -> CreatedTerminal {
        let target = try await createSession(named: name, arguments: [command.executable] + command.arguments)
        let attachment = launch(["attach", "--session", target.session], socket: target.socket, keepEnded: keepEnded)
        return CreatedTerminal(session: target.session, socket: target.socket, launch: attachment,
                               terminal: target.terminal)
    }

    private struct RouteReply: Decodable {
        struct Engine: Decodable { let socket: String }
        let version: Int
        let result: Engine
    }

    private var environment: [String] {
        ["XDG_RUNTIME_DIR=\(runtime.path)"] + (stateFile.map { ["RUWAC_STATE_FILE=\($0.path)"] } ?? [])
    }

    var imageDirectory: URL {
        get throws {
            let directory = runtime.appending(path: "draft-images")
            try Self.privateDirectory(directory)
            return directory
        }
    }

    private static func privateDirectory(_ directory: URL) throws {
        let files = FileManager.default
        do {
            try files.createDirectory(at: directory, withIntermediateDirectories: true,
                                      attributes: [.posixPermissions: 0o700])
        } catch where (error as NSError).code == NSFileWriteFileExistsError {}
        let attributes = try files.attributesOfItem(atPath: directory.path)
        guard attributes[.type] as? FileAttributeType == .typeDirectory,
              (attributes[.ownerAccountID] as? NSNumber)?.uint32Value == geteuid(),
              (attributes[.posixPermissions] as? NSNumber)?.intValue == 0o700 else {
            throw DesktopError.failed("RUWAC requires a private, user-owned directory for its terminal engine.")
        }
    }
}

struct DaemonTerminal: View {
    let title: String
    let command: TerminalLaunch
    let state: WorkspacePaneState

    var body: some View {
        Group {
            if let launch = state.daemonLaunch {
                LiveTerminal(launch: launch, active: state.active, retained: { state.terminal(for: launch) },
                             draftDestination: state.draftDestination,
                             allowsFileLinks: !command.isSSH && !state.terminalEnded)
                    .id(state.session)
            } else if let issue = state.daemonIssue {
                StatusPanel(title: "Terminal Unavailable", message: issue) { start() }
            } else {
                ProgressView("Starting terminal…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .onAppear { if state.daemonIssue == nil { start() } }
    }

    private func start() { state.startDaemonTerminal(title: title, command: command) }
}

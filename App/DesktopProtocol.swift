import Foundation

enum TerminalSizingPolicy: String, Sendable {
    case legacy = "legacy_minimum"
    case controllerOwned = "controller_owned"
}

struct TerminalSizingStatus: Decodable, Equatable, Sendable {
    let session: String
    let rows: Int
    let cols: Int
    let controllerPresent: Bool

    enum CodingKeys: String, CodingKey {
        case session, rows, cols, controllerPresent = "controller_present"
    }
}

struct DesktopSession: Decodable, Identifiable, Hashable, Sendable {
    let sessionID: String
    let name: String
    let engine: String?
    let socket: String?
    let sizePolicy: String?
    let dormant: Bool?

    init(sessionID: String, name: String, engine: String?, socket: String?, sizePolicy: String?, dormant: Bool? = nil) {
        self.sessionID = sessionID
        self.name = name
        self.engine = engine
        self.socket = socket
        self.sizePolicy = sizePolicy
        self.dormant = dormant
    }

    var isDormant: Bool { dormant == true }
    var id: String { "\(socket ?? "")\u{0}\(sessionID)" }
    var usesControllerSizing: Bool { sizePolicy == TerminalSizingPolicy.controllerOwned.rawValue }

    enum CodingKeys: String, CodingKey {
        case sessionID = "id", name, engine, socket = "engine_socket", sizePolicy = "size_policy", dormant
    }
}

struct LiveTerminalIdentity: Codable, Equatable, Sendable {
    let window: String
    let pane: String
    let pid: Int

    func validate() throws {
        try DesktopClient.requireID(window, kind: "window")
        try DesktopClient.requireID(pane, kind: "pane")
        guard pid > 0 else { throw DesktopError.invalidTarget }
    }
}

struct CreatedDesktopSession: Decodable, Sendable {
    let session: String
    let window: String?
    let pane: String?
    let pid: Int?

    var initialTerminal: LiveTerminalIdentity? {
        guard let window, let pane, let pid else { return nil }
        let terminal = LiveTerminalIdentity(window: window, pane: pane, pid: pid)
        return (try? terminal.validate()) != nil ? terminal : nil
    }
}

struct DesktopWindow: Decodable, Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let panes: [String]
}

struct DesktopPane: Decodable, Identifiable, Hashable, Sendable {
    let id: String
    let window: String
    let ended: Bool
}

struct PaneRoute: Identifiable, Hashable, Sendable {
    let session: DesktopSession
    let window: DesktopWindow
    let pane: DesktopPane
    var id: String { pane.id }
}

struct DesktopCapture: Decodable, Sendable {
    let pane: String
    let text: String
    let ended: Bool
    let buffer: String?
    let format: String?
}

enum DesktopError: LocalizedError, Equatable {
    case invalidMachine, invalidTarget, invalidReply, outputLimit, timeout
    case failed(String), refused(String)

    var errorDescription: String? {
        switch self {
        case .invalidMachine: "Enter a name, a valid SSH host or alias, and a valid port. The RUWAC command must be ruwac or an absolute path."
        case .invalidTarget: "The selected RUWAC target is invalid. Refresh the session list."
        case .invalidReply: "The server did not return the expected RUWAC reply."
        case .outputLimit: "The remote command exceeded the output limit."
        case .timeout: "The remote command timed out. Refresh its state before repeating an action."
        case .failed(let message): message
        case .refused(let code): "RUWAC refused the operation (\(code)). Refresh the session list before trying again."
        }
    }
}

protocol DesktopCommand: Sendable {
    func run(_ arguments: [String], input: Data?) async throws -> Data
}

struct DesktopClient: Sendable {
    let command: any DesktopCommand
    private let listSiblingEngines: Bool
    private let commandForLocalSocket: (@Sendable (String) -> any DesktopCommand)?

    init(command: any DesktopCommand, listSiblingEngines: Bool = true,
         commandForLocalSocket: (@Sendable (String) -> any DesktopCommand)? = nil) {
        self.command = command
        self.listSiblingEngines = listSiblingEngines
        self.commandForLocalSocket = commandForLocalSocket
    }

    func sessions(on machine: Machine) async throws -> [DesktopSession] {
        if machine.isExample { return [Self.demoSession] }
        // The CLI aggregates live engines and annotates their socket paths where needed.
        let options = machine.isLocal && listSiblingEngines ? ["-ls", "--json", "--all-engines"] : ["-ls", "--json"]
        let reply = try await command.run(invocation(machine, remote: [machine.executable] + options), input: nil)
        let rows = try decode(Envelope<[DesktopSession]>.self, from: reply).value()
        guard Set(rows.map(\.id)).count == rows.count else { throw DesktopError.invalidReply }
        return rows
    }

    func panes(in session: DesktopSession, on machine: Machine) async throws -> [PaneRoute] {
        if machine.isExample { return Self.demoPanes }
        try Self.requireID(session.sessionID, kind: "session")
        let parameters = ["session": session.sessionID]
        let windows: [DesktopWindow] = try await request("window.list", params: parameters, on: machine, socket: session.socket)
        let panes: [DesktopPane] = try await request("pane.list", params: parameters, on: machine, socket: session.socket)
        let byID = Dictionary(grouping: panes, by: \.id)
        guard Set(windows.map(\.id)).count == windows.count, byID.values.allSatisfy({ $0.count == 1 }) else {
            throw DesktopError.invalidReply
        }
        // A window can change between the two reads. Require matching membership in both replies.
        return windows.flatMap { window in
            Set(window.panes).count == window.panes.count ? window.panes.compactMap { id in
                guard let pane = byID[id]?.first, pane.window == window.id else { return nil }
                return PaneRoute(session: session, window: window, pane: pane)
            } : []
        }
    }

    func capture(_ route: PaneRoute, on machine: Machine) async throws -> DesktopCapture {
        if machine.isExample {
            return DesktopCapture(pane: route.pane.id, text: route.pane.ended ?
                "Review finished.\nProcess exited with status 0.\n" :
                "RUWAC workspace sample\n[09:41] 24 checks passed\n[09:41] Waiting for the next change…\n", ended: route.pane.ended,
                buffer: "active", format: "plain")
        }
        try Self.requireID(route.pane.id, kind: "pane")
        let snapshot: DesktopCapture = try await request("pane.capture", params: [
            "pane": route.pane.id, "lines": 200, "buffer": "active", "format": "plain",
        ], on: machine, socket: route.session.socket)
        guard snapshot.pane == route.pane.id, snapshot.buffer == nil || snapshot.buffer == "active",
              snapshot.format == nil || snapshot.format == "plain" else { throw DesktopError.invalidReply }
        return snapshot
    }

    @discardableResult
    func createSession(named name: String, on machine: Machine, arguments: [String]? = nil,
                       sizePolicy: TerminalSizingPolicy = .legacy, socket: String? = nil) async throws -> String {
        try await createSessionDetails(named: name, on: machine, arguments: arguments,
                                       sizePolicy: sizePolicy, socket: socket).session
    }

    func createSessionDetails(named name: String, on machine: Machine, arguments: [String]? = nil,
                              sizePolicy: TerminalSizingPolicy = .legacy, socket: String? = nil) async throws -> CreatedDesktopSession {
        guard !machine.isExample else { throw DesktopError.invalidTarget }
        try Self.requireSessionName(name)
        if machine.isLocal, socket == nil {
            _ = try await command.run(["start"], input: nil)
        }
        var parameters: [String: Any] = ["name": name]
        if let arguments { parameters["argv"] = arguments }
        if sizePolicy == .controllerOwned {
            let features: Capabilities = try await request("capabilities", params: [:], on: machine, socket: socket)
            guard features.controllerOwnedSizing == 1 else {
                throw DesktopError.failed("This RUWAC engine does not support controller-owned sizing.")
            }
            parameters["size_policy"] = sizePolicy.rawValue
        }
        let created: CreatedDesktopSession = try await request("session.create", params: parameters, on: machine, socket: socket)
        try Self.requireID(created.session, kind: "session")
        return created
    }

    /// Returns daemon-reported milliseconds since the last visible output, if available.
    @discardableResult
    func requireLiveTerminal(_ terminal: LiveTerminalIdentity, session: String, socket: String) async throws -> UInt64? {
        try terminal.validate()
        try Self.requireID(session, kind: "session")
        try Self.requireSocketPath(socket)
        let job: TerminalJob = try await request("job.query", params: ["pane": terminal.pane], on: .local, socket: socket)
        guard job.session == session, job.window == terminal.window, job.id == terminal.pane,
              job.pid == terminal.pid, job.phase == "running" else {
            throw DesktopError.failed("The saved agent terminal is no longer available.")
        }
        return job.lastOutputAgeMilliseconds
    }

    func sizingStatus(for session: DesktopSession, on machine: Machine) async throws -> TerminalSizingStatus {
        try Self.requireID(session.sessionID, kind: "session")
        if machine.isExample {
            return TerminalSizingStatus(session: session.sessionID, rows: 24, cols: 80, controllerPresent: false)
        }
        let status: TerminalSizingStatus = try await request("session.size", params: ["session": session.sessionID],
                                                              on: machine, socket: session.socket)
        guard status.session == session.sessionID, status.rows > 0, status.cols > 0 else {
            throw DesktopError.invalidReply
        }
        return status
    }

    func createWindow(in session: DesktopSession, on machine: Machine) async throws {
        guard !machine.isExample else { throw DesktopError.invalidTarget }
        try Self.requireID(session.sessionID, kind: "session")
        let _: CreatedWindow = try await request("window.create", params: ["session": session.sessionID], on: machine, socket: session.socket)
    }

    func terminalArguments(for route: PaneRoute, on machine: Machine) throws -> [String] {
        try Self.requireID(route.session.sessionID, kind: "session")
        try Self.requireID(route.window.id, kind: "window")
        if let socket = route.session.socket { try Self.requireSocketPath(socket) }
        let remote = try remoteArguments(machine, socket: route.session.socket,
            command: ["attach", "--session", route.session.sessionID, "--window", route.window.id, "--viewer"])
        return try invocation(machine, remote: remote, interactive: true)
    }

    func request<Value: Decodable>(
        _ method: String, params: [String: Any], on machine: Machine, socket: String? = nil
    ) async throws -> Value {
        let id = UUID().uuidString
        let input = try JSONSerialization.data(withJSONObject: ["version": 0, "id": id, "method": method, "params": params])
        let remote = try remoteArguments(machine, socket: socket, command: ["request"])
        let transport: any DesktopCommand
        if machine.isLocal, let socket, let commandForLocalSocket {
            try Self.requireSocketPath(socket)
            transport = commandForLocalSocket(socket)
        } else {
            transport = command
        }
        let data = try await transport.run(invocation(machine, remote: remote), input: input)
        let reply = try decode(Envelope<Value>.self, from: data)
        guard reply.id == id else { throw DesktopError.invalidReply }
        return try reply.value()
    }

    func remoteArguments(_ machine: Machine, socket: String?, command: [String]) throws -> [String] {
        guard !machine.isLocal, let socket else { return [machine.executable] + command }
        try Self.requireSocketPath(socket)
        return [machine.executable, "--socket", socket] + command
    }

    static func requireSessionName(_ name: String) throws {
        guard !name.isEmpty, name.utf8.count <= 256, !name.contains(where: \.isNewline), !name.utf8.contains(0) else {
            throw DesktopError.invalidTarget
        }
    }

    static func requireSocketPath(_ socket: String) throws {
        guard socket.hasPrefix("/"), Machine.singleLine(socket, limit: 1_024) else { throw DesktopError.invalidTarget }
    }

    static func quote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    func invocation(_ machine: Machine, remote: [String], interactive: Bool = false) throws -> [String] {
        if machine.isLocal { return Array(remote.dropFirst()) }
        return try machine.sshArguments(interactive: interactive, allowPrompt: interactive) + [remote.map(Self.quote).joined(separator: " ")]
    }

    private func decode<Value: Decodable>(_ type: Value.Type, from data: Data) throws -> Value {
        guard let value = try? JSONDecoder().decode(type, from: data) else { throw DesktopError.invalidReply }
        return value
    }

    static func requireID(_ value: String, kind: String) throws {
        guard value.range(of: "\\A\(kind)_[a-f0-9]{32}\\z", options: .regularExpression) != nil else {
            throw DesktopError.invalidTarget
        }
    }

    private struct Envelope<Value: Decodable>: Decodable {
        let version: Int
        let id: String?
        let result: Value?
        let error: Refusal?

        enum CodingKeys: String, CodingKey { case version, id, result, error }

        init(from decoder: any Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            version = try fields.decode(Int.self, forKey: .version)
            id = try fields.decodeIfPresent(String.self, forKey: .id)
            switch (fields.contains(.result), fields.contains(.error)) {
            case (true, false):
                result = try fields.decode(Value.self, forKey: .result)
                error = nil
            case (false, true):
                result = nil
                error = try fields.decode(Refusal.self, forKey: .error)
            default: throw DesktopError.invalidReply
            }
        }

        func value() throws -> Value {
            guard version == 0 else { throw DesktopError.invalidReply }
            if let error { throw DesktopError.refused(error.code) }
            guard let result else { throw DesktopError.invalidReply }
            return result
        }
    }

    private struct Refusal: Decodable { let code: String }
    private struct Capabilities: Decodable {
        let controllerOwnedSizing: Int?
        enum CodingKeys: String, CodingKey { case controllerOwnedSizing = "controller_owned_sizing" }
    }
    private struct TerminalJob: Decodable {
        let id: String
        let window: String
        let session: String
        let pid: Int?
        let phase: String
        let lastOutputAgeMilliseconds: UInt64?

        enum CodingKeys: String, CodingKey {
            case id, window, session, pid, phase
            case lastOutputAgeMilliseconds = "last_output_age_ms"
        }
    }
    private struct CreatedWindow: Decodable { let window: String }

    private static let demoSession = DesktopSession(sessionID: "session_" + String(repeating: "a", count: 32),
        name: "Workbench", engine: "0.4.85", socket: nil, sizePolicy: "controller_owned")
    private static let demoPanes = ["Build log", "Archived review"].enumerated().map { index, title in
        let pane = "pane_" + String(repeating: String(index + 1), count: 32)
        let window = DesktopWindow(id: "window_" + String(repeating: String(index + 1), count: 32), name: title, panes: [pane])
        return PaneRoute(session: demoSession, window: window, pane: DesktopPane(id: pane, window: window.id, ended: index != 0))
    }
}
